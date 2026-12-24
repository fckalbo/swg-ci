"""One numeric-host refusal for the identity-provider broker (W9-4 ruling R2d, T14).

Used by the sidecar save (``admin_keycloak_broker``), by ``parse_broker_request`` on the privileged
path and by keycloak-init's Test (``scripts/identity/keycloak_configure_ai_swg.py``). keycloak-init
mounts this file read-only at ``/scripts/broker_host.py``, so it imports nothing but the standard
library.

- IPv4 is read the way the resolver reads it (glibc ``inet_aton``): hex, octal, dotless decimal and
  the short forms ``a.b`` / ``a.b.c``. A trailing dot is stripped first.
- IPv6 is read with or without brackets; a zone id (``%eth0`` or RFC 6874 ``%25eth0``) is stripped
  before the check and never hides the address.
- The refused set is the SIEM destination set (``siem_forwarder._refused_reason``): cloud metadata,
  unspecified, loopback, link-local, multicast.
- Every IPv6 form that carries an IPv4 address gets the IPv4 check: mapped ``::ffff:0:0/96``,
  compatible ``::/96``, SIIT ``::ffff:0:0:0/96``, NAT64 ``64:ff9b::/96`` and ``64:ff9b:1::/48``
  (every RFC 6052 reading), 6to4 ``2002::/16``, Teredo ``2001::/32`` (server and client) and the
  ISATAP interface id ``0:5efe`` / ``200:5efe`` under any prefix.
- A host that looks numeric but does not parse is refused. A name gets no reason here: names are
  resolved and checked by keycloak-init's Test.
"""

from __future__ import annotations

import ipaddress
import re

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

METADATA_ADDRESSES = frozenset({ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254")})

_INVALID = "not a valid address"
_ZONE = "a zone id (only link-local addresses carry one)"
_V4_PART = re.compile(r"^(0[xX][0-9a-fA-F]*|0[0-7]*|[1-9][0-9]*)$")
_HEXISH = re.compile(r"^0[xX]")
_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIIT = ipaddress.IPv6Network("::ffff:0:0:0/96")
_COMPATIBLE = ipaddress.IPv6Network("::/96")
_SIXTOFOUR = ipaddress.IPv6Network("2002::/16")


def _split_host(host: str) -> tuple[str, str | None]:
    """Brackets and zone id off: ``("fe80::1", "eth0")``."""
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    zone = None
    if "%" in h:
        h, zone = h.split("%", 1)
        if zone.startswith("25"):
            zone = zone[2:]
    return h, zone


def _inet_aton(text: str) -> ipaddress.IPv4Address | None:
    """glibc ``inet_aton``: 1 to 4 parts, each hex (``0x``), octal (leading ``0``) or decimal; the
    last part fills the remaining bytes. ``None`` when it does not parse."""
    parts = text.split(".")
    if not 1 <= len(parts) <= 4 or any(not _V4_PART.match(p) for p in parts):
        return None
    values: list[int] = []
    for p in parts:
        if p[:2] in ("0x", "0X"):
            values.append(int(p[2:] or "0", 16))
        elif len(p) > 1 and p.startswith("0"):
            values.append(int(p, 8))
        else:
            values.append(int(p, 10))
    *head, last = values
    if any(v > 255 for v in head) or last >= 1 << (8 * (4 - len(head))):
        return None
    number = 0
    for v in head:
        number = (number << 8) | v
    number = (number << (8 * (4 - len(head)))) | last
    return ipaddress.IPv4Address(number)


def _looks_numeric(text: str) -> bool:
    last = text.rstrip(".").rsplit(".", 1)[-1]
    return bool(last) and (last.isdigit() or bool(_HEXISH.match(last)))


def numeric_host_address(host: str) -> IPAddress | None:
    """The address a numeric host means (zone id dropped), or ``None`` for a name or garbage."""
    text, _zone = _split_host(host)
    if ":" in text:
        try:
            return ipaddress.IPv6Address(text)
        except ValueError:
            return None
    if text.endswith("."):
        text = text[:-1]
    if not text:
        return None
    return _inet_aton(text)


def _rfc6052(value: int, plen: int) -> ipaddress.IPv4Address | None:
    """IPv4 inside a NAT64 address for one RFC 6052 prefix length, if that reading is well formed
    (u-octet, bits 64-71, zero; suffix zero)."""
    b = value.to_bytes(16, "big")
    if plen == 96:
        return ipaddress.IPv4Address(b[12:16])
    if b[8] != 0:
        return None
    if plen == 64:
        v4, suffix = b[9:13], b[13:]
    elif plen == 56:
        v4, suffix = b[7:8] + b[9:12], b[12:]
    elif plen == 48:
        v4, suffix = b[6:8] + b[9:11], b[11:]
    else:
        return None
    if any(suffix):
        return None
    return ipaddress.IPv4Address(v4)


def embedded_ipv4(addr: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Every IPv4 address an IPv6 address carries, in the order they are checked."""
    if addr.ipv4_mapped is not None:
        return [addr.ipv4_mapped]
    value = int(addr)
    if addr in _SIIT or addr in _COMPATIBLE or addr in _NAT64_WKP:
        return [ipaddress.IPv4Address(value & 0xFFFFFFFF)]
    if addr in _NAT64_LOCAL:
        found = [_rfc6052(value, plen) for plen in (48, 56, 64, 96)]
        return [a for a in found if a is not None]
    found = []
    if addr in _SIXTOFOUR and addr.sixtofour is not None:
        found.append(addr.sixtofour)
    if addr.teredo is not None:  # 2001::/32: (server, client), client already un-inverted
        found.extend(addr.teredo)
    if (value >> 32) & 0xFDFFFFFF == 0x5EFE:  # ISATAP interface id 0:5efe or 200:5efe, any prefix
        found.append(ipaddress.IPv4Address(value & 0xFFFFFFFF))
    return found


def _category(ip: IPAddress) -> str | None:
    if ip in METADATA_ADDRESSES:
        return "a cloud metadata address"
    if ip.is_unspecified:
        return "an unspecified address"
    if ip.is_loopback:
        return "a loopback address"
    if ip.is_link_local:
        return "a link-local address"
    if ip.is_multicast:
        return "a multicast address"
    return None


def address_refused_reason(ip: IPAddress) -> str | None:
    """Category of a parsed address (embedded IPv4 included), or ``None`` when allowed."""
    if ip.version == 6:
        # The IPv4 inside first, so the reason names what the wrapper really reaches.
        for inner in embedded_ipv4(ip):
            reason = _category(inner)
            if reason:
                return f"{reason} ({inner} inside {ip})"
    return _category(ip)


def refused_host_reason(host: str) -> str | None:
    """Why a host may not be a provider address, or ``None`` (allowed address, or a name)."""
    text, zone = _split_host(host)
    addr = numeric_host_address(host)
    if addr is None:
        if ":" in text or "%" in (host or "") or _looks_numeric(text):
            return _INVALID
        return None
    reason = address_refused_reason(addr)
    if reason:
        return reason
    if zone is not None:
        return _ZONE
    return None
