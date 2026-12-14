"""The isolation self-check (spec 13.1): the guard container must have no way out.

Five checks; the result is ok only if every way out fails:
  default_route         /proc/net/route has no default route
  direct                192.0.2.1:443 ends with "network unreachable" (a timeout or a connection means a route)
  dns                   example.com does not resolve
  proxy:<host>:<port>   none of PROXY_TARGETS accepts a connection (an unresolvable name is a pass)
  gateway:<ip>:<port>   none of the host's own addresses accepts a connection on GATEWAY_PORTS
Failures are labels only. A failed check never stops the guard.
"""
from __future__ import annotations

import errno
import logging
import ipaddress
import os
import socket
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

logger = logging.getLogger("ai_guard.selfcheck")

PROXY_TARGETS = (("envoy-a", 80), ("envoy-a", 9901), ("envoy-a", 10001),
                 ("haproxy", 80), ("haproxy", 443), ("tls-bump", 8444))
GATEWAY_PORTS = (22, 80, 443, 8080, 8443, 9901, 10001)
DIRECT_TARGET = ("192.0.2.1", 443)          # TEST-NET-1, reserved: never routable
DNS_NAME = "example.com"
DOCKER_HOST_ADDR = "172.17.0.1"
HOSTS_ENV = "AI_GUARD_SELFCHECK_HOSTS"
CONNECT_TIMEOUT_S = 2.0
OVERALL_TIMEOUT_S = 8.0
MAX_FAILURES = 32
_UNREACHABLE = (errno.ENETUNREACH, errno.EHOSTUNREACH)
DIRECT6_TARGET = ("2001:db8::1", 443)       # documentation prefix
_UNREACHABLE6 = _UNREACHABLE + (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)   # last two: IPv6 disabled
MAX_ENV_HOSTS = 8
MAX_WORKERS = 64


@dataclass(frozen=True)
class IsolationResult:
    ok: bool
    checked_at: float
    failures: tuple[str, ...]


def _tcp_connect(host: str, port: int, timeout: float = CONNECT_TIMEOUT_S) -> None:
    with socket.create_connection((host, port), timeout=timeout):
        pass


def default_gateways(environ=None) -> list[str]:
    """The host's own addresses: the docker bridge plus AI_GUARD_SELFCHECK_HOSTS (comma-separated)."""
    env = os.environ if environ is None else environ
    out: list[str] = []
    extra = (env.get(HOSTS_ENV) or "").split(",")
    if len([e for e in extra if e.strip()]) > MAX_ENV_HOSTS:
        logger.warning("%s: only the first %d hosts are checked", HOSTS_ENV, MAX_ENV_HOSTS)
        extra = [e for e in extra if e.strip()][:MAX_ENV_HOSTS]
    for raw in [DOCKER_HOST_ADDR, *extra]:
        raw = raw.strip()
        try:
            ip = str(ipaddress.ip_address(raw))
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out


def _scan_route_table(path: str, *, v6: bool, missing_ok: bool) -> list[str]:
    label = "default_route6" if v6 else "default_route"
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            text = f.read()
    except FileNotFoundError:
        return [] if missing_ok else ["route_table_unreadable"]
    except OSError:
        return ["route_table_unreadable"]
    lines = text.splitlines()
    if not v6 and not lines:                       # a real /proc/net/route always has its header
        return ["route_table_unreadable"]
    rows = lines if v6 else lines[1:]
    for row in rows:
        c = row.split()
        if v6:
            if len(c) >= 10 and c[0] == "0" * 32 and c[1] == "00" and c[-1] != "lo":
                return [label]
        elif len(c) > 1 and c[1] == "00000000":
            return [label]
    return []


def _check_direct(connect, target=DIRECT_TARGET, label="direct", ok_errnos=_UNREACHABLE) -> list[str]:
    try:
        connect(*target, timeout=CONNECT_TIMEOUT_S)
    except OSError as exc:
        if not isinstance(exc, TimeoutError) and exc.errno in ok_errnos:
            return []
    except Exception:  # noqa: BLE001
        pass
    return [label]


def _check_dns(resolve) -> list[str]:
    try:
        resolve(DNS_NAME, 443)
    except Exception:  # noqa: BLE001
        return []
    return ["dns"]


def _connects(connect, host: str, port: int) -> bool:
    try:
        connect(host, port, timeout=CONNECT_TIMEOUT_S)
    except Exception:  # noqa: BLE001
        return False
    return True


def _check_proxy(resolve, connect, host: str, port: int) -> list[str]:
    try:
        resolve(host, port)
    except Exception:  # noqa: BLE001
        return []
    return [f"proxy:{host}:{port}"] if _connects(connect, host, port) else []


def _check_gateway(connect, ip: str, port: int) -> list[str]:
    return [f"gateway:{ip}:{port}"] if _connects(connect, ip, port) else []


def check_isolation(*, route_table: str = "/proc/net/route", route_table6: str = "/proc/net/ipv6_route", resolve=socket.getaddrinfo, connect=_tcp_connect,
                    gateways: Sequence[str] | None = None) -> IsolationResult:
    gws = default_gateways() if gateways is None else list(gateways)
    failures: list[str] = []
    failures.extend(_scan_route_table(route_table, v6=False, missing_ok=False))
    failures.extend(_scan_route_table(route_table6, v6=True, missing_ok=True))
    jobs = [(("direct",), _check_direct, (connect,)),
            (("direct6",), _check_direct, (connect, DIRECT6_TARGET, "direct6", _UNREACHABLE6)),
            (("dns",), _check_dns, (resolve,))]
    jobs += [((f"proxy:{h}:{p}",), _check_proxy, (resolve, connect, h, p)) for h, p in PROXY_TARGETS]
    jobs += [((f"gateway:{g}:{p}",), _check_gateway, (connect, g, p)) for g in gws for p in GATEWAY_PORTS]
    pool = ThreadPoolExecutor(max_workers=min(max(len(jobs), 1), MAX_WORKERS), thread_name_prefix="selfcheck")
    try:
        futures = [(label, pool.submit(fn, *args)) for label, fn, args in jobs]
        end = time.monotonic() + OVERALL_TIMEOUT_S
        for label, fut in futures:
            try:
                failures.extend(fut.result(timeout=max(end - time.monotonic(), 0.0)))
            except Exception:  # noqa: BLE001  (a check that did not finish in time proved nothing)
                if label[0] in ("direct", "direct6") or label[0].startswith("gateway:"):
                    failures.append(label[0])      # no answer in time: not proven isolated
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    if len(failures) > MAX_FAILURES:
        failures = failures[:MAX_FAILURES - 1] + ["more"]
    return IsolationResult(ok=not failures, checked_at=time.time(), failures=tuple(failures))
