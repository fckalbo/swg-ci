"""CONNECT policy (F-084, W2-A): no raw tunnel through the proxy.

The decision table (CTO rulings, 30 Nov 2026):

- **Ports.** 443, plus the admin's list (``PORTS_KEY`` in Redis, 1-65535, ``/admin/network/connect-ports``).
  Anything else is refused: "port not allowed".
- **Appeal TLS (W3-R1 r5/r8).** Exactly one more CONNECT: the appliance data address
  (``SWG_DATA_IP`` only — never ``APPEAL_BYPASS_HOST``) on port **8443**, tunnelled and logged
  "not inspected (appeal TLS listener)". Not added to ``ALWAYS_PORTS``. Management address, any
  other IP, any other port on the data address, and a host name for the appliance on 8443 stay
  refused. ``APPEAL_BYPASS_HOST`` still drives plain ``:80`` appeal path bypass only.
- **IP literals.** Refused, "IP address destination", unless the IP is on the tenant allow list
  (``swg:whitelist``). An IP on the block list (``swg:blocklist``) is refused. An allow-listed IP is
  inspected by the SNI the client sends when inspection is on (envoy-standard routes an IP CONNECT to the
  bump; with no SNI the bump cannot mint a certificate and the handshake fails: fail closed). With
  inspection off it is tunnelled and logged "not inspected", because the admin chose it.
- **Names, inspection on.** Inspected. The built-in never-inspect list and the operator's bypass list
  (``SWG_TLS_INSPECT_BYPASS``) stay uninspected, by name only and on 443 only, and are still subject to the
  block list. A name the bump cannot mint a certificate for is refused, never tunnelled raw.
- **Names, inspection off** (Lite/Community with inspection disabled; the HA and single profiles, which
  have no bump until F-006): tunnelled on an allowed port and logged "not inspected".

``decide_connect`` is pure and stdlib-only (the live test's fake sidecar runs it); ``evaluate`` reads the
port list and the tenant's allow and block lists from Redis and fails closed: an unreadable list is empty.

W2-B1 adds:

- **Plain HTTP to an IP literal** (and upgrades, review P3-4) follows the IP-literal rule above:
  ``decide_plain_ip``. The Wasm filter refuses ports outside the list itself and sends every IP literal here.
- **Cacheable name tunnels** (review P3-2): the Wasm L2 key now carries the port, so an uninspected name
  tunnel (inspection off) may be cached again; refusals, IP tunnels and anything inspected may not
  (``connect_cacheable``). Only for a filter that says its key is port-bound (``PORT_KEYED_HEADER``).
- ``SWG_TLS_INSPECT_BYPASS`` entries written ``*.bank.com`` or ``bank.com.`` read as ``bank.com`` (P4-1), and
  a CONNECT authority with userinfo (``@``) is refused (P4-3).
"""

from __future__ import annotations

import functools
import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

REASON_PORT = "port not allowed"
REASON_IP = "IP address destination"
REASON_BLOCKED_IP = "blocked IP address"
REASON_NOT_INSPECTABLE = "name cannot be inspected"
REASON_BAD_TARGET = "bad CONNECT target"
NOT_INSPECTED_BUILTIN = "not inspected (built-in never-inspect list)"
NOT_INSPECTED_OPERATOR = "not inspected (operator bypass list)"
NOT_INSPECTED_OFF = "not inspected (TLS inspection off)"
NOT_INSPECTED_IP = "not inspected (allow-listed IP, TLS inspection off)"
NOT_INSPECTED_APPEAL_TLS = "not inspected (appeal TLS listener)"
INSPECTED = "inspected"
INSPECTED_IP = "inspected (allow-listed IP)"

ALWAYS_PORTS: tuple[int, ...] = (443,)
# W3-R1 r5: the single extra CONNECT the data TLS listener needs (not in ALWAYS_PORTS).
APPEAL_CONNECT_PORT = 8443
PORTS_KEY = "swg:connect_extra_ports"   # global (all tenants): a set of port numbers as strings
# Sent by my-wasm-filter on every classify call: its L2 key carries the port (an older filter does not send it).
PORT_KEYED_HEADER = "x-amastan-l2-port"

# Certificate-pinned or update channels that fail (or must not be decrypted) behind a TLS-inspecting
# proxy. Suffix match: "apple.com" covers "push.apple.com". (Also sidecar/app/tls_inspect.py.)
DEFAULT_BYPASS_SUFFIXES: tuple[str, ...] = (
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "dl.delivery.mp.microsoft.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "push.apple.com",
    "mtalk.google.com",
)

_LABEL = re.compile(r"^[a-z0-9-]{1,63}$")


@dataclass(frozen=True)
class ConnectDecision:
    action: str          # "refuse" | "inspect" | "tunnel"
    reason: str | None   # the refusal reason, or the "not inspected (...)" label; None when inspected
    host: str = ""
    port: int = 0
    is_ip: bool = False


def parse_target(target: str) -> tuple[str, int] | None:
    """``https://host:port``, ``host:port`` or ``[v6]:port`` (no port: https, 443) -> (host, port)."""
    raw = (target or "").strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw if "://" in raw else "https://" + raw)
        host = (parts.hostname or "").strip().rstrip(".").lower()
    except ValueError:
        return None
    if "@" in parts.netloc:
        # Userinfo (P4-3): the decision would be about the host after "@" while Envoy routes the whole string.
        return None
    try:
        port = parts.port if parts.port is not None else 443
    except ValueError:
        # Out of range (e.g. 99999): still a port, refused "port not allowed"; anything else is garbage.
        m = re.search(r":(\d+)$", parts.netloc)
        if not m:
            return None
        port = int(m.group(1))
    return (host, port) if host else None


def _suffix_match(host: str, suffixes) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes if s)


def inspectable_name(host: str) -> bool:
    """A DNS name the TLS bump can mint a certificate for (appliance-cli/internal/tlsbump NormalizeSNI)."""
    return "." in host and all(_LABEL.match(label) for label in host.split("."))


def _canonical_ip(host: str) -> str:
    """IP literal as a comparable string; IPv4-mapped IPv6 becomes the mapped IPv4."""
    try:
        addr = ipaddress.ip_address((host or "").strip())
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def decide_connect(
    target: str,
    *,
    inspection: bool,
    extra_ports: frozenset[int],
    ip_allowed: Callable[[str], bool],
    ip_blocked: Callable[[str], bool],
    operator_suffixes: tuple[str, ...] = (),
    appeal_connect_host: str = "",
) -> ConnectDecision:
    parsed = parse_target(target)
    if parsed is None:
        return ConnectDecision("refuse", REASON_BAD_TARGET)
    host, port = parsed
    # W3-R1 r5: CONNECT <data-ip>:8443 only (appeals / Preparing). Host names never match.
    appeal_ip = _canonical_ip(appeal_connect_host)
    target_ip = _canonical_ip(host)
    if appeal_ip and target_ip == appeal_ip and port == APPEAL_CONNECT_PORT:
        return ConnectDecision("tunnel", NOT_INSPECTED_APPEAL_TLS, appeal_ip, port, True)
    if port not in ALWAYS_PORTS and port not in extra_ports:
        return ConnectDecision("refuse", REASON_PORT, host, port)
    ip = target_ip
    if ip:
        if ip_blocked(ip):
            return ConnectDecision("refuse", REASON_BLOCKED_IP, ip, port, True)
        if not ip_allowed(ip):
            return ConnectDecision("refuse", REASON_IP, ip, port, True)
        if inspection:
            return ConnectDecision("inspect", None, ip, port, True)
        return ConnectDecision("tunnel", NOT_INSPECTED_IP, ip, port, True)
    if not inspection:
        return ConnectDecision("tunnel", NOT_INSPECTED_OFF, host, port)
    if port == 443:
        if _suffix_match(host, DEFAULT_BYPASS_SUFFIXES):
            return ConnectDecision("tunnel", NOT_INSPECTED_BUILTIN, host, port)
        if _suffix_match(host, operator_suffixes):
            return ConnectDecision("tunnel", NOT_INSPECTED_OPERATOR, host, port)
    if not inspectable_name(host):
        return ConnectDecision("refuse", REASON_NOT_INSPECTABLE, host, port)
    return ConnectDecision("inspect", None, host, port)


def audit_reason(d: ConnectDecision) -> str:
    """The reason the Activity log records for a CONNECT the Wasm filter reports (/audit/tunnel)."""
    if d.reason:
        return d.reason
    return INSPECTED_IP if d.is_ip else INSPECTED


def connect_cacheable(d: ConnectDecision, *, port_keyed: bool) -> bool:
    """May the Wasm filter cache this CONNECT verdict (review P3-2)? Only an uninspected name tunnel with
    inspection off, and only when the filter's L2 key carries the port (``PORT_KEYED_HEADER``): a cached allow
    for :443 then never opens :22. Refusals, IP tunnels and anything inspected (decided per CONNECT) are not."""
    return port_keyed and d.action == "tunnel" and not d.is_ip and d.reason == NOT_INSPECTED_OFF


def _ip_literal(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


def _plain_target(url: str) -> tuple[str, int] | None:
    """``http(s)://[user@]host[:port]/...`` -> (host, port); the scheme's default port when absent."""
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        host = (parts.hostname or "").strip().rstrip(".").lower()
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return (host, port) if host else None


def decide_plain_ip(
    url: str,
    *,
    ip_allowed: Callable[[str], bool],
    ip_blocked: Callable[[str], bool],
) -> ConnectDecision | None:
    """Plain HTTP or an upgrade to an IP literal (review P3-4): the rule for IP literals above. A refusal, or
    None (a name, or an allow-listed IP: classified as usual). The Wasm filter has already refused a port
    outside the list."""
    parsed = _plain_target(url)
    ip = _ip_literal(parsed[0]) if parsed else ""
    if not ip:
        return None
    port = parsed[1] if parsed else 0
    if ip_blocked(ip):
        return ConnectDecision("refuse", REASON_BLOCKED_IP, ip, port, True)
    if not ip_allowed(ip):
        return ConnectDecision("refuse", REASON_IP, ip, port, True)
    return None


def refusal_html(reason: str) -> str:
    return (f"<h1>Blocked by Amastan</h1><p>The proxy refused this connection: {reason}.</p>"
            "<p>Contact your administrator if you need it.</p>")


def validate_ports(raw: object) -> list[int]:
    """The admin's extra CONNECT ports: a list of integers 1-65535 (no bool, no strings, no floats)."""
    if not isinstance(raw, list):
        raise ValueError("ports must be a list of integers 1-65535")
    out = set()
    for p in raw:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise ValueError(f"port {p!r} is not an integer 1-65535")
        out.add(p)
    return sorted(out)


def operator_suffixes_from_env(value: str | None) -> tuple[str, ...]:
    """``SWG_TLS_INSPECT_BYPASS``: comma-separated name suffixes (a suffix covers the name and its subdomains).
    ``*.bank.com`` and ``bank.com.`` read as ``bank.com``; an entry that still holds ``*`` is ignored (it
    could never match). One warning per distinct value (P4-1)."""
    return _operator_suffixes((value or "").strip())


@functools.lru_cache(maxsize=16)
def _operator_suffixes(value: str) -> tuple[str, ...]:
    out: list[str] = []
    notes: list[str] = []
    for raw in value.split(","):
        entry = raw.strip().lower()
        if not entry:
            continue
        name = entry
        while name.startswith("*."):
            name = name[2:]
        name = name.strip(".")
        if not name or "*" in name:
            notes.append(f"{entry!r} ignored")
            continue
        if name != entry.lstrip("."):
            notes.append(f"{entry!r} read as {name!r}")
        out.append(name)
    if notes:
        logger.warning("SWG_TLS_INSPECT_BYPASS: %s (a suffix covers the name and its subdomains)", "; ".join(notes))
    return tuple(out)


def ports_from_members(members) -> frozenset[int]:
    """Stored port entries (bytes or str): the valid ones, 1-65535; anything else is left out."""
    out = set()
    for m in members or ():
        s = m.decode(errors="replace") if isinstance(m, bytes) else str(m)
        if s.isascii() and s.isdigit() and 1 <= int(s) <= 65535:
            out.add(int(s))
    return frozenset(out)


async def load_extra_ports() -> frozenset[int]:
    """The admin's list from Redis. Unreadable or invalid entries: left out (fail closed: 443 only)."""
    from . import database

    try:
        members = await database.redis_client.smembers(PORTS_KEY)
    except Exception:  # noqa: BLE001 - any Redis failure means "no extra port"
        return frozenset()
    return ports_from_members(members)


async def _member(key: str, value: str) -> bool:
    from . import database

    try:
        return bool(await database.redis_client.sismember(key, value))
    except Exception:  # noqa: BLE001 - unreadable list: not allow-listed (refused), not block-listed
        return False


def appeal_tls_connect_ip(data_ip: str | None = None) -> str:
    """The single IP literal allowed for CONNECT to the data TLS listener (:8443).

    Keys on ``SWG_DATA_IP`` only (W3-R1 r8): valid non-loopback, non-unspecified IPv4, with
    IPv4-mapped ``::ffff:<v4>`` normalized to IPv4. ``APPEAL_BYPASS_HOST`` never opens this hole
    (it still drives plain ``:80`` appeal path bypass only). A host name never opens the hole.
    """
    from . import config

    raw = data_ip if data_ip is not None else getattr(config, "SWG_DATA_IP", "") or ""
    ip = _canonical_ip(raw)
    if not ip:
        return ""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    # Only IPv4 (mapped forms already normalized by _canonical_ip).
    if not isinstance(addr, ipaddress.IPv4Address):
        return ""
    if addr.is_unspecified or addr.is_loopback:
        return ""
    return str(addr)


async def evaluate(url: str, tenant_id: str | None) -> ConnectDecision:
    """``decide_connect`` with this appliance's settings and the tenant's lists."""
    import os

    from . import config
    from .auth import get_tenant_key

    tid = (tenant_id or "global").strip() or "global"
    parsed = parse_target(url)
    ip = _canonical_ip(parsed[0]) if parsed else ""
    allowed = blocked = False
    if ip:
        blocked = await _member(get_tenant_key("swg:blocklist", tenant_id=tid), ip)
        allowed = await _member(get_tenant_key("swg:whitelist", tenant_id=tid), ip)
    return decide_connect(
        url,
        inspection=bool(config.TLS_INSPECTION_ENABLED),
        extra_ports=await load_extra_ports(),
        ip_allowed=lambda _ip: allowed,
        ip_blocked=lambda _ip: blocked,
        operator_suffixes=operator_suffixes_from_env(os.getenv("SWG_TLS_INSPECT_BYPASS")),
        appeal_connect_host=appeal_tls_connect_ip(),
    )


async def evaluate_plain_ip(url: str, tenant_id: str | None) -> ConnectDecision | None:
    """``decide_plain_ip`` with the tenant's lists (an unreadable list: not allow-listed, so refused)."""
    from .auth import get_tenant_key

    parsed = _plain_target(url)
    ip = _ip_literal(parsed[0]) if parsed else ""
    if not ip:
        return None
    tid = (tenant_id or "global").strip() or "global"
    blocked = await _member(get_tenant_key("swg:blocklist", tenant_id=tid), ip)
    allowed = await _member(get_tenant_key("swg:whitelist", tenant_id=tid), ip)
    return decide_plain_ip(url, ip_allowed=lambda _ip: allowed, ip_blocked=lambda _ip: blocked)
