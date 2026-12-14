"""URL parsing, wildcard matching, and SSRF guardrails (no I/O dependencies)."""

import hashlib
import ipaddress
import socket
from urllib.parse import urlparse


def extract_hostname(url: str) -> str:
    """Return normalized hostname without port (punycode ASCII), or empty on parse failure."""
    try:
        host = urlparse(url).netloc.split(":")[0].strip()
        if not host:
            return ""
        return normalize_hostname_idna(host)
    except Exception:
        return ""


def normalize_hostname_idna(host: str) -> str:
    """Lowercase ASCII hostname (IDN→punycode). Keep in sync with Wasm `policy_snapshot::normalize_host` (FA-037)."""
    host = (host or "").strip().rstrip(".")
    if not host:
        return ""
    try:
        import idna  # type: ignore[import-untyped]

        return idna.encode(host, uts46=True).decode("ascii").lower()
    except ImportError:
        return host.encode("idna").decode("ascii").lower()
    except Exception:
        return host.lower()


def www_alias_hosts(hostname: str) -> list[str]:
    """Exact host plus www/apex sibling for policy-set lookups.

    Bulk feeds often list apex (``facebook.com``) while browsers send
    ``www.facebook.com``. Only the first label ``www`` is folded.
    """
    host = (hostname or "").strip().rstrip(".").lower()
    if not host:
        return []
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    aliases = [host]
    labels = [part for part in host.split(".") if part]
    if len(labels) < 2:
        return aliases
    if labels[0] == "www" and len(labels) >= 3:
        apex = ".".join(labels[1:])
        if apex not in aliases:
            aliases.append(apex)
    elif labels[0] != "www":
        www = "www." + host
        if www not in aliases:
            aliases.append(www)
    return aliases


def sanitize_url_for_logging(url: str) -> str:
    """Strip query string from URLs before logging or Mongo storage."""
    if not url:
        return ""
    return url.split("?", 1)[0]


_SCAN_PATH_LEGACY_ALIASES = {
    "kasm_isolation": "rbi_isolation",
    "goblin_isolation": "rbi_isolation",
    "kasm_capacity_full": "rbi_capacity_full",
    "kasm_overflow_degraded": "rbi_overflow_degraded",
}


def canonical_scan_path(scan_path: str | None) -> str:
    """Normalize legacy RBI scan_path values for display and reporting."""
    raw = (scan_path or "").strip() or "unknown"
    return _SCAN_PATH_LEGACY_ALIASES.get(raw, raw)


def wildcard_parent_domains(hostname: str) -> list[str]:
    """Parent domain suffixes used for active-wildcard base matching."""
    parts = [part for part in hostname.split(".") if part]
    if len(parts) <= 2:
        return []
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def wildcard_base_from_pattern(wildcard: str) -> str:
    """Strip leading ``*.`` from a wildcard pattern to get the base domain."""
    if wildcard.startswith("*."):
        return wildcard[2:]
    return wildcard


def normalize_threat_feed_url(url: str) -> str:
    """Strip whitespace for threat-feed Redis key lookup."""
    return (url or "").strip()


def threat_feed_hash(url: str) -> str:
    """SHA-256 hex digest used in threat-feed and classify cache Redis keys."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def matches_wildcard(domain: str, wildcard: str) -> bool:
    """True when ``domain`` matches a ``*.suffix`` or exact wildcard pattern."""
    if wildcard.startswith("*."):
        suffix = wildcard[2:]
        return domain.endswith("." + suffix) or domain == suffix
    return domain == wildcard


def _appliance_role_ips() -> tuple[str, ...]:
    """Management/data role addresses from env (never hard-coded lab octets)."""
    try:
        from . import config

        out: list[str] = []
        for attr in ("SWG_MGMT_IP", "SWG_DATA_IP"):
            val = (getattr(config, attr, "") or "").strip()
            if val:
                out.append(val)
        return tuple(out)
    except Exception:
        return ()


_SSRF_BLOCKED_LITERALS = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_48 = ipaddress.IPv6Network("64:ff9b:1::/48")


def _nat64_embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """IPv4 tail inside Well-Known NAT64 prefix 64:ff9b::/96 only (RFC 6052 WKP)."""
    if ip in _NAT64_WKP:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _ip_is_ssrf_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True when ``ip`` must not be used for outbound page-text fetch (SSRF guard)."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_48:
            return True
        embedded = _nat64_embedded_ipv4(ip)
        if embedded is not None:
            return _ip_is_ssrf_blocked(embedded)
    if ip.is_multicast:
        return True
    if ip.is_reserved:
        return True
    if not ip.is_global:
        return True
    if str(ip).lower() in _SSRF_BLOCKED_LITERALS:
        return True
    for role in _appliance_role_ips():
        try:
            if ip == ipaddress.ip_address(role):
                return True
        except ValueError:
            continue
    return False


def _hostname_is_ip_literal(hostname: str) -> bool:
    """True when ``hostname`` is an IPv4/IPv6 address (not a DNS name)."""
    text = (hostname or "").strip().strip("[]")
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _host_header_value(hostname: str, port: int, default_port: int) -> str:
    """``Host`` header for pinned fetch (bracketed IPv6 literals per RFC 7230)."""
    if _hostname_is_ip_literal(hostname):
        bare = hostname.strip().strip("[]")
        try:
            ipaddress.IPv6Address(bare)
            display = f"[{bare}]"
        except ValueError:
            display = bare
    else:
        display = hostname
    if port != default_port:
        return f"{display}:{port}"
    return display


def _ip_is_internal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Backward-compatible alias for tests and policy hooks."""
    return _ip_is_ssrf_blocked(ip)


def resolve_pinned_peer(hostname: str, port: int | None) -> str | None:
    """Resolve ``hostname`` once; return the peer IP to connect to, or ``None`` if blocked."""
    host = (hostname or "").lower().rstrip(".")
    if not host or host in ("localhost", "169.254.169.254"):
        return None
    try:
        literal = ipaddress.ip_address(host)
        if _ip_is_ssrf_blocked(literal):
            return None
        return host
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return None
    peers: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            return None
        if _ip_is_ssrf_blocked(ip):
            return None
        peers.append(sockaddr[0])
    if not peers:
        return None
    return peers[0]


def build_pinned_page_fetch_request(url: str) -> tuple[str, dict[str, str], dict] | None:
    """Resolve once and build a GET target pinned to the validated peer IP.

    Returns ``(request_url, headers, extensions)`` where ``headers`` carries the
    original ``Host`` and ``extensions`` may include ``sni_hostname`` for HTTPS.
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if not hostname:
            return None
        scheme = (parsed.scheme or "http").lower()
        if scheme not in ("http", "https"):
            return None
        default_port = 443 if scheme == "https" else 80
        port = parsed.port or default_port
        peer = resolve_pinned_peer(hostname, port)
        if peer is None:
            return None
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        try:
            ipaddress.IPv6Address(peer)
            host_part = f"[{peer}]"
        except ValueError:
            host_part = peer
        pinned_url = f"{scheme}://{host_part}:{port}{path}"
        headers: dict[str, str] = {"Host": _host_header_value(hostname, port, default_port)}
        extensions: dict = {}
        if scheme == "https" and not _hostname_is_ip_literal(hostname):
            extensions["sni_hostname"] = hostname
        return pinned_url, headers, extensions
    except Exception:
        return None


def _hostname_resolves_to_internal(hostname: str) -> bool:
    """Resolve hostname; block if any A/AAAA record is private/reserved."""
    return resolve_pinned_peer(hostname, None) is None


def is_internal_or_reserved(url: str) -> bool:
    """SSRF guardrail for page-text fetches (literal IP + DNS resolution)."""
    try:
        hostname = urlparse(url).hostname
        if not hostname:
            return True
        return build_pinned_page_fetch_request(url) is None
    except Exception:
        return True
