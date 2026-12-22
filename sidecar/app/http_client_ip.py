"""Trusted client IP extraction for rate limits and audit (anti XFF spoofing)."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from typing import Any

from fastapi import Request

from . import config

logger = logging.getLogger(__name__)

# Admin UI peers resolved from ADMIN_UI_PROXY_HOSTS: re-resolved at most once per minute
# (a recreated admin-ui container gets a new address), with a bounded DNS wait.
_CONSOLE_PROXY_CACHE_SECONDS = 60.0
_CONSOLE_PROXY_RESOLVE_TIMEOUT_SECONDS = 2.0
_console_proxy_cache: dict[str, Any] = {}
# Proxy names in TRUSTED_PROXY_IPS / TRUSTED_TLS_PROXY_IPS (Docker names): resolved at most every
# 30 s, a name that does not resolve (its container not started yet) retried after 5 s. Every
# classify call reads the client address: no blocking lookup per request (W3-R1 r4).
_PEER_DNS_TTL_SECONDS = 30.0
_PEER_DNS_MISS_TTL_SECONDS = 5.0
_PEER_DNS_CACHE: dict[str, tuple[float, frozenset[str]]] = {}
# The paths HAProxy fe_sidecar_tls (data :8443) sends to classify :8000 instead of the TLS pilot
# listener (pf15-B): `acl is_appeal path_beg /appeal` + `use_backend be_sidecar_classify if is_appeal`,
# config/haproxy.cfg:104-105 and config/haproxy/haproxy-standard.cfg:99-100. path_beg is a
# case-sensitive prefix of the raw path, query excluded: /appeal, /appeal/..., /appeals, /appealx
# match; /Appeal, /%61ppeal do not. test_w6r_xff_haproxy_appeal_only.py keeps both equal (W6R-XFF).
HAPROXY_CLASSIFY_PATH_PREFIXES: tuple[str, ...] = ("/appeal",)


def _parse_ip(value: str) -> str | None:
    """Return normalized IP string or None when invalid.

    An IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) becomes the mapped IPv4 string so token
    binding, rate limits and appeals compare equal to the IPv4 form (W3-R1 r5 P2).
    """
    text = (value or "").strip()
    if not text:
        return None
    # Strip :port if present (IPv4); bracketed IPv6 → inner host for ipaddress.
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        host, _port = text.rsplit(":", 1)
        if _port.isdigit():
            text = host
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _resolve_trusted_peer(part: str) -> set[str]:
    """Resolve one TRUSTED_PROXY_IPS entry (literal IP or Docker DNS hostname)."""
    token = (part or "").strip()
    if not token:
        return set()
    ip = _parse_ip(token)
    if ip:
        return {ip}
    now = time.monotonic()
    hit = _PEER_DNS_CACHE.get(token)
    if hit is not None and now < hit[0]:
        return set(hit[1])
    out: set[str] = set()
    try:
        for info in socket.getaddrinfo(token, None, type=socket.SOCK_STREAM):
            parsed = _parse_ip(info[4][0])
            if parsed:
                out.add(parsed)
    except OSError as exc:
        logger.warning("TRUSTED_PROXY_IPS hostname %r did not resolve: %s", token, exc)
    ttl = _PEER_DNS_TTL_SECONDS if out else _PEER_DNS_MISS_TTL_SECONDS
    _PEER_DNS_CACHE[token] = (now + ttl, frozenset(out))
    return out


def _peers_from(raw: str) -> frozenset[str]:
    raw = (raw or "").strip()
    if not raw:
        return frozenset()
    out: set[str] = set()
    for part in raw.split(","):
        out.update(_resolve_trusted_peer(part.strip()))
    return frozenset(out)


def _trusted_proxy_peers() -> frozenset[str]:
    """Configured immediate peers allowed to supply forwarded client IP headers (main listener)."""
    return _peers_from(config.TRUSTED_PROXY_IPS)


def _trusted_tls_proxy_peers() -> frozenset[str]:
    """The proxy in front of the data TLS listener (HAProxy :8443 -> SIDECAR_PILOT_TLS_PORT)."""
    return _peers_from(getattr(config, "TRUSTED_TLS_PROXY_IPS", "") or "")


def _listener_port(request: Request) -> int | None:
    """The local port the request arrived on (ASGI ``server``), never a header."""
    try:
        server = request.scope.get("server") or (None, None)
        return int(server[1]) if server[1] is not None else None
    except (TypeError, ValueError, IndexError, AttributeError):
        return None


def _haproxy_sends_path_to_classify(request: Request) -> bool:
    """Whether HAProxy's ACL sends this path to classify :8000 (``HAPROXY_CLASSIFY_PATH_PREFIXES``).

    HAProxy matches the raw path (not decoded, up to ``?``): the ASGI ``raw_path`` (uvicorn:
    undecoded, no query string); the decoded ``path`` only when the server gives no ``raw_path``.
    """
    raw = request.scope.get("raw_path")
    if isinstance(raw, (bytes, bytearray)):
        path = bytes(raw).split(b"?", 1)[0].decode("latin-1")
    else:
        path = str(request.scope.get("path") or "")
    return path.startswith(HAPROXY_CLASSIFY_PATH_PREFIXES)


def _xff_rightmost_client_ip(xfwd: str) -> str | None:
    """Use rightmost valid IP in X-Forwarded-For (client cannot append after the proxy)."""
    parts = [p.strip() for p in xfwd.split(",") if p.strip()]
    for candidate in reversed(parts):
        ip = _parse_ip(candidate)
        if ip:
            return ip
    return None


def client_ip_for_rate_limit(request: Request) -> str:
    """Client IP for rate limiting — not spoofable via XFF unless peer is a trusted proxy.

    Default (``TRUST_PROXY_CLIENT_IP=false``): uses the TCP peer only.
    When proxy trust is enabled, the immediate peer must be the proxy of the listener the request
    arrived on (W3-R1 r4, restored by W6R-XFF): HAProxy (``TRUSTED_TLS_PROXY_IPS``), which
    overwrites ``X-Forwarded-For`` with its TCP source, for any path on the full-pilot port
    (``SIDECAR_PILOT_TLS_PORT``) and, on any other port, only for the paths its ACL sends to
    classify ``:8000`` (``HAPROXY_CLASSIFY_PATH_PREFIXES``, pf15-B); the enrolment listener
    (``SIDECAR_DATA_PLANE_PORT``, reached directly) trusts nobody; the full-pilot port trusts
    only HAProxy (not Envoy); elsewhere Envoy (``TRUSTED_PROXY_IPS``), whose ``/appeal*`` routes
    overwrite it with the downstream address. Then ``x-envoy-external-address`` (Envoy peers
    only) or the rightmost ``X-Forwarded-For`` hop.
    """
    peer = ""
    try:
        if request.client and request.client.host:
            peer = str(request.client.host)
    except Exception:
        peer = ""

    peer_ip = _parse_ip(peer) or peer or "unknown"

    if not config.TRUST_PROXY_CLIENT_IP:
        return peer_ip[:64]

    port = _listener_port(request)
    if port is not None and port == config.SIDECAR_DATA_PLANE_PORT:
        return peer_ip[:64]
    pilot_tls = port is not None and port == config.SIDECAR_PILOT_TLS_PORT
    tls_peers = _trusted_tls_proxy_peers()
    if tls_peers and peer_ip in tls_peers:
        # HAProxy sends any path to the full-pilot port and only its /appeal* ACL paths to
        # classify :8000 (pf15-B): anything else from that peer did not come through that ACL.
        if not pilot_tls and not _haproxy_sends_path_to_classify(request):
            return peer_ip[:64]
        # HAProxy never sets x-envoy-external-address: only the entry it wrote counts.
        xfwd = request.headers.get("x-forwarded-for") or ""
        ip = _xff_rightmost_client_ip(xfwd) if xfwd else None
        return (ip or peer_ip)[:64]
    # Full-pilot listener: only HAProxy is a valid proxy on this port.
    if pilot_tls:
        return peer_ip[:64]

    trusted = _trusted_proxy_peers()
    if not trusted or peer_ip not in trusted:
        return peer_ip[:64]

    envoy_ext = request.headers.get("x-envoy-external-address") or request.headers.get(
        "X-Envoy-External-Address"
    )
    if envoy_ext:
        ip = _parse_ip(envoy_ext.strip())
        if ip:
            return ip[:64]

    xfwd = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")
    if xfwd:
        ip = _xff_rightmost_client_ip(xfwd)
        if ip:
            return ip[:64]

    return peer_ip[:64]


def _resolve_console_proxy_peers(raw: str) -> frozenset[str]:
    """Blocking resolve of ADMIN_UI_PROXY_HOSTS entries (literal IPs or Docker DNS names)."""
    out: set[str] = set()
    for part in raw.split(","):
        out.update(_resolve_trusted_peer(part.strip()))
    return frozenset(ip for ip in out if not _is_unsafe_trusted_peer_ip(ip))


async def _console_proxy_peers() -> frozenset[str]:
    """Addresses of the Admin UI nginx, cached for a minute; empty when unset or unresolvable."""
    raw = (config.ADMIN_UI_PROXY_HOSTS or "").strip()
    if not raw:
        return frozenset()
    now = time.monotonic()
    cache = _console_proxy_cache
    if cache.get("raw") == raw and now - float(cache.get("at", -1e9)) < _CONSOLE_PROXY_CACHE_SECONDS:
        return cache["peers"]
    # W6F LAB1-CONSOLE-SIGNIN-HANG: on the sign-in pool, not the default executor classify fills.
    from .blocking_crypto import console_auth_executor

    try:
        peers = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(
                console_auth_executor(), _resolve_console_proxy_peers, raw
            ),
            timeout=_CONSOLE_PROXY_RESOLVE_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.warning("ADMIN_UI_PROXY_HOSTS %r did not resolve within %.0f s", raw, _CONSOLE_PROXY_RESOLVE_TIMEOUT_SECONDS)
        peers = frozenset()
    cache.update(raw=raw, at=now, peers=peers)
    return peers


async def console_client_ip(request: Request) -> str:
    """Browser address for console sign-in throttles (F-035, F-094).

    Behind the Admin UI the TCP peer is its nginx container for every browser, so the address
    comes from X-Forwarded-For when (and only when) the peer is that nginx (ADMIN_UI_PROXY_HOSTS).
    nginx sets ``$proxy_add_x_forwarded_for``: the rightmost hop is the address nginx saw.
    ``x-envoy-external-address`` is not read here: nginx passes it through from the browser.
    Any other peer falls back to ``client_ip_for_rate_limit`` (TCP peer unless Envoy is trusted).
    """
    peer = ""
    try:
        if request.client and request.client.host:
            peer = str(request.client.host)
    except Exception:
        peer = ""
    peer_ip = _parse_ip(peer)
    if peer_ip and not ipaddress.ip_address(peer_ip).is_loopback and peer_ip in await _console_proxy_peers():
        xfwd = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")
        if xfwd:
            ip = _xff_rightmost_client_ip(xfwd)
            if ip:
                return ip[:64]
        return peer_ip[:64]
    return client_ip_for_rate_limit(request)


def _is_unsafe_trusted_peer_ip(ip: str) -> bool:
    """Reject wildcards and non-routable placeholders in TRUSTED_PROXY_IPS."""
    if ip in ("0.0.0.0", "::", "::0"):
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if addr.is_unspecified or addr.is_multicast:
        return True
    return False


def validate_trust_proxy_config() -> None:
    """Fail fast when proxy trust is enabled without explicit trusted peers."""
    if any(ch in (config.ADMIN_UI_PROXY_HOSTS or "") for ch in ("*", "/", "%")):
        raise RuntimeError(
            "ADMIN_UI_PROXY_HOSTS must be a comma-separated list of discrete IPs or hostnames "
            "(no wildcards, CIDR, or netmasks)."
        )
    if any(ch in (getattr(config, "TRUSTED_TLS_PROXY_IPS", "") or "") for ch in ("*", "/", "%")):
        raise RuntimeError(
            "TRUSTED_TLS_PROXY_IPS must be a comma-separated list of discrete IPs or hostnames "
            "(no wildcards, CIDR, or netmasks)."
        )
    if not config.TRUST_PROXY_CLIENT_IP:
        return
    raw = (config.TRUSTED_PROXY_IPS or "").strip()
    if not raw:
        raise RuntimeError(
            "TRUST_PROXY_CLIENT_IP is enabled but TRUSTED_PROXY_IPS is empty; "
            "list explicit Envoy/sidecar peer IPs (no wildcards or CIDR ranges)."
        )
    if any(ch in raw for ch in ("*", "/", "%")):
        raise RuntimeError(
            "TRUSTED_PROXY_IPS must be a comma-separated list of discrete IPs or hostnames "
            "(no wildcards, CIDR, or netmasks)."
        )
    for name, raw_list, peers in (
        ("TRUSTED_PROXY_IPS", raw, _trusted_proxy_peers()),
        ("TRUSTED_TLS_PROXY_IPS", getattr(config, "TRUSTED_TLS_PROXY_IPS", "") or "", _trusted_tls_proxy_peers()),
    ):
        if not peers:
            # The proxies start after the sidecar is healthy (compose depends_on), so their Docker
            # names may not resolve yet: not a reason to stop the sidecar (W3-R1 r4). Until they
            # resolve, nobody is trusted and the TCP peer is the address (fails closed).
            if raw_list.strip():
                logger.warning("%s: no entry resolves yet; forwarded addresses are ignored until one does", name)
            continue
        unsafe = sorted(ip for ip in peers if _is_unsafe_trusted_peer_ip(ip))
        if unsafe:
            raise RuntimeError(f"{name} contains unsafe entries: {', '.join(unsafe[:5])}")
        if len(peers) > 64:
            raise RuntimeError(f"{name} has too many entries (max 64 discrete IPs)")
