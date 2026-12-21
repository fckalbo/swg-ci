"""W6F LABA-05: is the internet reachable from the appliance? (Health row, Prometheus gauges.)

Lab A S38 cut the appliance's default route: Health said "all healthy" and no alert fired, because the
only gateway probe (``swg_synthetic_gateway_up``) comes from a manual cron script. This check runs in
every sidecar (every shipped layout, Community included) with the standard library only:

* TCP: a plain connect to outside IPv4 addresses (``SWG_UPSTREAM_PROBE_TCP_TARGETS``, default two
  public DNS resolver addresses on 443, never a customer's site), closed at once. Nothing is sent, so no
  personal data can leave. IPv4 literals only, so this check does not depend on DNS.
* DNS: one ``A`` query for a fixed name (``SWG_UPSTREAM_PROBE_DNS_NAME``, default ``example.com``) to
  the proxy's own DNS servers (proxy-dns.json, the list Envoy resolves sites with). NOERROR or NXDOMAIN
  means a server answers; SERVFAIL, REFUSED or silence means it does not.
* Every ``SWG_UPSTREAM_PROBE_INTERVAL_SECONDS`` (default 30, 10 to 60). One prober per container (a
  file lock); the result goes to a state file every worker reads for Health, and to gauges Prometheus already
  scrapes (job ``sidecar``): ``swg_upstream_reachable{check="tcp"|"dns"}`` and
  ``swg_upstream_probe_last_run_timestamp_seconds`` (only after a run where both checks could run).

A check that cannot run (no valid address, no DNS server list) never reads as reachable: Health shows
"unknown" and the last-run gauge stops, so the InternetCheckNotRunning alert fires.

W6F round 2: a superadmin can set the addresses and the name in the console (Network > Overview,
``/admin/network/internet-check``, Redis ``swg:upstream_probe:settings``). The console value overrides
the environment; without one the environment or the default applies. The prober reads it on every run
and keeps the last console value it used (in its state file) while Redis does not answer.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import struct
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from prometheus_client import Gauge

logger = logging.getLogger(__name__)

DEFAULT_TCP_TARGETS = "1.1.1.1:443,8.8.8.8:443"
DEFAULT_DNS_NAME = "example.com"
DEFAULT_INTERVAL_S = 30.0
MIN_INTERVAL_S = 10.0
MAX_INTERVAL_S = 60.0  # InternetCheckNotRunning fires after 180 s without a complete check
TCP_TIMEOUT_S = 3.0
DNS_TIMEOUT_S = 2.0
# Health stops trusting a result older than this many intervals (and at least STALE_MIN_S).
STALE_INTERVALS = 3
STALE_MIN_S = 120.0

GUARD_FILE = Path("/etc/envoy/dynamic/proxy-dns.json")
STATE_PATH = Path(os.environ.get("SWG_UPSTREAM_PROBE_STATE", "/tmp/amastan-upstream-probe.json"))  # nosec B108
LOCK_PATH = Path(os.environ.get("SWG_UPSTREAM_PROBE_LOCK", "/tmp/amastan-upstream-probe.lock"))  # nosec B108

ROW_NAME = "Internet / upstream"
OVERRIDE_REDIS_KEY = "swg:upstream_probe:settings"  # W6F round 2: the console value (JSON)
REDIS_READ_TIMEOUT_S = 2.0

swg_upstream_reachable = Gauge(
    "swg_upstream_reachable",
    "1 when the appliance reached the internet in the last check (tcp: an outside address took a "
    "connection; dns: the proxy's DNS servers answered), 0 when not (W6F LABA-05).",
    ["check"],
    multiprocess_mode="livemostrecent",
)
swg_upstream_probe_last_run_timestamp_seconds = Gauge(
    "swg_upstream_probe_last_run_timestamp_seconds",
    "Unix time of the last internet check where both the TCP and the DNS check could run (W6F LABA-05).",
    multiprocess_mode="livemostrecent",
)


@dataclass(frozen=True)
class Check:
    """One check's result: ok True / False, or None when it could not run."""

    ok: bool | None
    detail: str


# --- settings --------------------------------------------------------------------------------------


def is_outside_ipv4(host: str) -> bool:
    """A canonical global unicast IPv4 literal (an inside address says nothing about the internet)."""
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    if str(addr) != host:
        return False
    return addr.is_global and not addr.is_multicast


def parse_tcp_targets(raw: str | None) -> tuple[list[tuple[str, int]], list[str]]:
    """``ip:port,ip:port`` -> (outside IPv4 targets, one problem per refused entry). Empty: defaults."""
    text = (raw or "").strip() or DEFAULT_TCP_TARGETS
    return parse_tcp_target_list(text.split(","))


def parse_tcp_target_list(entries: Iterable[str]) -> tuple[list[tuple[str, int]], list[str]]:
    """Console entries (``ip:port`` each), same rules as the environment; empty is a problem, not the default."""
    targets: list[tuple[str, int]] = []
    problems: list[str] = []
    for entry in (str(e).strip() for e in entries):
        if not entry:
            continue
        host, sep, port_text = entry.rpartition(":")
        if not sep or not port_text.isdigit() or not is_outside_ipv4(host):
            problems.append(f"{entry!r}: not an outside IPv4 address with a port")
            continue
        port = int(port_text)
        if not 1 <= port <= 65535:
            problems.append(f"{entry!r}: port out of range")
            continue
        targets.append((host, port))
    if not targets and not problems:
        problems.append("no check address is set")
    return targets, problems


_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def parse_dns_name(raw: str | None) -> str | None:
    """A plain public name with at least two labels (``example.com``); None when not usable."""
    if raw is None:
        return DEFAULT_DNS_NAME
    name = raw.strip().lower().rstrip(".")
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 253 or not all(_LABEL.match(lb) for lb in labels):
        return None
    if labels[-1] in ("localhost", "local", "internal", "lan", "home", "corp"):
        return None
    if labels[-1].isdigit():  # an IP literal (127.0.0.1) is an address, not a name (no TLD is numeric)
        return None
    return name


def parse_interval(raw: str | None) -> float:
    try:
        value = float(raw) if raw not in (None, "") else DEFAULT_INTERVAL_S
    except ValueError:
        return DEFAULT_INTERVAL_S
    if value != value:  # NaN
        return DEFAULT_INTERVAL_S
    return min(MAX_INTERVAL_S, max(MIN_INTERVAL_S, value))


@dataclass(frozen=True)
class Settings:
    tcp_targets: tuple[tuple[str, int], ...]
    target_problems: tuple[str, ...]
    dns_name: str | None
    interval_s: float
    override: dict | None = field(default=None, hash=False)  # the console value (W6F round 2)

    @property
    def source(self) -> str:
        return "environment" if self.override is None else "console"

    @classmethod
    def from_override(cls, doc: dict, *, interval_s: float) -> Settings:
        """The console value: no silent default for a missing or empty part."""
        raw_targets = doc.get("tcp_targets")
        entries = [str(x) for x in raw_targets] if isinstance(raw_targets, list) else []
        raw_name = doc.get("dns_name")
        targets, problems = parse_tcp_target_list(entries)
        return cls(
            tcp_targets=tuple(targets),
            target_problems=tuple(problems),
            dns_name=parse_dns_name(raw_name if isinstance(raw_name, str) else ""),
            interval_s=interval_s,
            override={"tcp_targets": entries, "dns_name": raw_name if isinstance(raw_name, str) else None},
        )

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> Settings:
        env = os.environ if environ is None else environ
        targets, problems = parse_tcp_targets(env.get("SWG_UPSTREAM_PROBE_TCP_TARGETS"))
        return cls(
            tcp_targets=tuple(targets),
            target_problems=tuple(problems),
            dns_name=parse_dns_name(env.get("SWG_UPSTREAM_PROBE_DNS_NAME")),
            interval_s=parse_interval(env.get("SWG_UPSTREAM_PROBE_INTERVAL_SECONDS")),
        )


async def read_override() -> tuple[dict | None, bool]:
    """(console value or None, Redis answered). Never raises."""
    try:
        from . import database
    except ImportError:  # pragma: no cover — script layout
        return None, False
    client = getattr(database, "redis_client", None)
    if client is None:
        return None, False
    try:
        raw = await asyncio.wait_for(client.get(OVERRIDE_REDIS_KEY), REDIS_READ_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 — Redis down or slow: the caller keeps what it had
        logger.debug("upstream probe: console setting not readable: %s", exc)
        return None, False
    if not raw:
        return None, True
    try:
        doc = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        doc = None
    # A value that is not an object is a console value nothing usable can come from ("not set up").
    return (doc if isinstance(doc, dict) else {"tcp_targets": [], "dns_name": None}), True


async def load_settings(env: Settings | None = None, *, state_path: Path | None = None) -> Settings:
    """The console value when there is one, else ``env``; Redis silent: the last console value used."""
    env = Settings.from_env() if env is None else env
    doc, answered = await read_override()
    if not answered:
        prev = read_state(state_path)
        cached = prev.get("override") if prev and prev.get("source") == "console" else None
        if isinstance(cached, dict):
            return Settings.from_override(cached, interval_s=env.interval_s)
        return env
    if doc is None:
        return env
    return Settings.from_override(doc, interval_s=env.interval_s)


# --- DNS wire format (RFC 1035, one question) ------------------------------------------------------


def build_dns_query(name: str, qid: int) -> bytes:
    """A recursive ``A IN`` query for ``name`` with id ``qid``."""
    header = struct.pack("!6H", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lb)]) + lb.encode("ascii") for lb in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!2H", 1, 1)


def parse_dns_reply(data: bytes, query: bytes) -> int | None:
    """The reply's RCODE when ``data`` answers ``query`` (same id, QR set, same question), else None."""
    if len(data) < 12 or data[:2] != query[:2]:
        return None
    flags = struct.unpack("!H", data[2:4])[0]
    if not flags & 0x8000:
        return None
    question = query[12:]
    if data[12:12 + len(question)] != question:
        return None
    return flags & 0x000F


def dns_rcode_answers(rcode: int | None) -> bool:
    """NOERROR (0) and NXDOMAIN (3) mean the server resolves; SERVFAIL, REFUSED, ... do not."""
    return rcode in (0, 3)


# --- the checks ------------------------------------------------------------------------------------


async def _tcp_one(host: str, port: int, timeout: float) -> bool:
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    return True


async def check_tcp(targets, timeout: float = TCP_TIMEOUT_S) -> Check:
    """Connect to every target at once (nothing is sent); one taking the connection is enough."""
    targets = list(targets)
    if not targets:
        return Check(None, "no outside address to check")
    results = await asyncio.gather(*(_tcp_one(h, p, timeout) for h, p in targets))
    answered = [f"{h}:{p}" for (h, p), ok in zip(targets, results) if ok]
    if answered:
        return Check(True, f"{answered[0]} took a connection")
    return Check(False, "no answer from " + ", ".join(f"{h}:{p}" for h, p in targets))


def _dns_one(server: tuple[str, int], name: str, timeout: float) -> int | None:
    query = build_dns_query(name, secrets.randbits(16))
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(server)  # replies from any other address are dropped by the kernel
            sock.send(query)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                sock.settimeout(left)
                rcode = parse_dns_reply(sock.recv(4096), query)
                if rcode is not None:
                    return rcode
        except (OSError, socket.timeout):
            return None


async def check_dns(resolvers, name: str | None, timeout: float = DNS_TIMEOUT_S) -> Check:
    """Ask every proxy DNS server at once; one resolving (NOERROR/NXDOMAIN) is enough."""
    resolvers = list(resolvers)
    if not resolvers:
        return Check(None, "no DNS server list (proxy-dns.json)")
    if not name:
        return Check(None, "SWG_UPSTREAM_PROBE_DNS_NAME is not a usable name")
    rcodes = await asyncio.gather(*(asyncio.to_thread(_dns_one, r, name, timeout) for r in resolvers))
    if any(dns_rcode_answers(rc) for rc in rcodes):
        return Check(True, "a DNS server answered")
    parts = [f"{a}:{p} {'no answer' if rc is None else f'rcode {rc}'}" for (a, p), rc in zip(resolvers, rcodes)]
    return Check(False, "; ".join(parts))


def _load_guard(path: Path) -> dict:
    try:
        from .proxy_dest_guard import load_guard_file
    except ImportError:  # pragma: no cover — script layout
        from proxy_dest_guard import load_guard_file  # type: ignore[no-redef]
    return load_guard_file(path)


def proxy_resolvers() -> list[tuple[str, int]]:
    """The DNS servers Envoy resolves sites with (proxy-dns.json), or [] when unreadable."""
    if not GUARD_FILE.is_file():
        return []
    try:
        guard = _load_guard(GUARD_FILE)
        return [(str(r["address"]), int(r["port"])) for r in guard.get("resolvers") or []]
    except Exception as exc:  # a broken file is "cannot check", never "reachable"
        logger.warning("upstream probe: cannot read the proxy DNS servers from %s: %s", GUARD_FILE, exc)
        return []


# --- state -----------------------------------------------------------------------------------------


def classify(tcp_ok: bool | None, dns_ok: bool | None) -> str:
    """reachable | unreachable | dns_down | not_known (a check that could not run never passes)."""
    if tcp_ok is False:
        return "unreachable"
    if dns_ok is False:
        return "dns_down"
    if tcp_ok is True and dns_ok is True:
        return "reachable"
    return "not_known"


def read_state(path: Path | None = None) -> dict | None:
    path = STATE_PATH if path is None else path
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    return data if isinstance(data, dict) else None


def write_state(record: dict, path: Path | None = None) -> None:
    """Atomic replace, so another worker never reads half a file."""
    path = STATE_PATH if path is None else path
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


async def _run_checks(settings: Settings) -> tuple[Check, Check]:
    tcp, dns = await asyncio.gather(
        check_tcp(settings.tcp_targets, TCP_TIMEOUT_S),
        check_dns(proxy_resolvers(), settings.dns_name, DNS_TIMEOUT_S),
    )
    if tcp.ok is None and settings.target_problems:
        tcp = Check(None, "; ".join(settings.target_problems))
    return tcp, dns


async def check_now(settings: Settings) -> dict:
    """One check for the console's Test button: no state file, no gauge (the Health row stays the prober's)."""
    tcp, dns = await _run_checks(settings)
    return {
        "state": classify(tcp.ok, dns.ok),
        "tcp": {"ok": tcp.ok, "detail": tcp.detail},
        "dns": {"ok": dns.ok, "detail": dns.detail},
    }


async def probe_once(*, settings: Settings | None = None, state_path: Path | None = None,
                     now: float | None = None) -> dict:
    """Run both checks, keep "since" across runs of the same state, write the state, set the gauges."""
    settings = Settings.from_env() if settings is None else settings
    tcp, dns = await _run_checks(settings)
    now = time.time() if now is None else now
    state = classify(tcp.ok, dns.ok)
    prev = read_state(state_path)
    since = prev.get("since") if prev and prev.get("state") == state else None
    record = {
        "state": state,
        "since": float(since) if isinstance(since, (int, float)) else now,
        "checked_at": now,
        "interval_s": settings.interval_s,
        "tcp": {"ok": tcp.ok, "detail": tcp.detail},
        "dns": {"ok": dns.ok, "detail": dns.detail},
        "source": settings.source,
    }
    if settings.override is not None:
        record["override"] = settings.override  # kept for a Redis outage (load_settings)
    write_state(record, state_path)
    for label, result in (("tcp", tcp), ("dns", dns)):
        if result.ok is not None:
            swg_upstream_reachable.labels(label).set(1.0 if result.ok else 0.0)
    if tcp.ok is not None and dns.ok is not None:
        swg_upstream_probe_last_run_timestamp_seconds.set(now)
    if not prev or prev.get("state") != state:
        log = logger.info if state == "reachable" else logger.warning
        log("upstream probe: internet %s (tcp: %s; dns: %s)", state, tcp.detail, dns.detail)
    return record


class ProbeLock:
    """A non-blocking flock: one prober per container; released when its process ends."""

    def __init__(self, path: Path | None = None):
        self.path = LOCK_PATH if path is None else path
        self._fd: int | None = None

    def acquire(self) -> bool:
        if self._fd is not None:
            return True
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self._fd = fd
        return True

    def release(self) -> None:
        if self._fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None


def _log_settings(settings: Settings) -> None:
    where = "the console setting" if settings.source == "console" else "SWG_UPSTREAM_PROBE_TCP_TARGETS"
    for problem in settings.target_problems:
        logger.warning("upstream probe: %s: address refused: %s", where, problem)
    if settings.dns_name is None:
        logger.warning("upstream probe: %s: the DNS name is not usable; DNS is not checked", where)


async def run_forever(settings: Settings | None = None) -> None:
    """Every worker runs this; only the lock holder probes (another takes over if it dies).

    ``settings`` come from the environment; a console value (read on every run) overrides them.
    """
    env = Settings.from_env() if settings is None else settings
    lock = ProbeLock()
    last: Settings | None = None
    while True:
        try:
            if lock.acquire():
                current = await load_settings(env)
                if current != last:
                    _log_settings(current)
                    last = current
                await probe_once(settings=current)
        except asyncio.CancelledError:
            lock.release()
            raise
        except Exception:
            logger.warning("upstream probe run failed", exc_info=True)
        await asyncio.sleep(env.interval_s)


def start_background_task() -> None:
    """Called from the app lifespan on every worker (no Redis, no leader lock)."""
    from .async_runtime import create_tracked_task

    create_tracked_task(run_forever(), name="upstream_probe")


# --- Health ----------------------------------------------------------------------------------------


def _iso(ts: Any) -> str | None:
    if not isinstance(ts, (int, float)):
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()


_DETAIL = {"reachable": "reachable", "unreachable": "unreachable", "dns_down": "dns_not_answering"}
_STATUS = {"reachable": "healthy", "unreachable": "unhealthy", "dns_down": "unhealthy"}


def health_row(*, state_path: Path | None = None, now: float | None = None) -> dict:
    """The "Internet / upstream" Health row. Never healthy without a fresh, complete check."""
    now = time.time() if now is None else now
    row: dict[str, Any] = {"name": ROW_NAME, "id": "internet", "group": "core"}
    rec = read_state(state_path)
    if not rec:
        return {**row, "status": "unknown", "detail": "not_checked_yet"}
    checked = rec.get("checked_at")
    interval = rec.get("interval_s") if isinstance(rec.get("interval_s"), (int, float)) else DEFAULT_INTERVAL_S
    row["checked_at"] = _iso(checked)
    if not isinstance(checked, (int, float)) or now - checked > max(STALE_INTERVALS * interval, STALE_MIN_S):
        return {**row, "status": "unknown", "detail": "check_stale"}
    state = rec.get("state")
    if state not in _STATUS:
        return {**row, "status": "unknown", "detail": "check_not_set_up"}
    out = {**row, "status": _STATUS[state], "detail": _DETAIL[state]}
    if state != "reachable":
        out["since"] = _iso(rec.get("since"))
    return out


def health_detail(*, state_path: Path | None = None, now: float | None = None) -> dict:
    """``/api/dashboard/health-details`` entry (Overview "internet" arch): healthy True/False/None."""
    row = health_row(state_path=state_path, now=now)
    if row["status"] == "healthy":
        return {"healthy": True}
    if row["status"] == "unhealthy":
        return {"healthy": False, "message": row["detail"]}
    return {"healthy": None, "message": row["detail"]}
