"""Public bind locks: never 0.0.0.0, never Amastan lab IPs (farm); appliance data plane rules."""

from __future__ import annotations

import ipaddress

AMASTAN_LAB_IPS = frozenset({"192.168.122.78", "192.168.122.79"})
WILDCARD_BINDS = frozenset({"0.0.0.0", "::", "::0", "*", "[::]"})


class BindError(ValueError):
    pass


def _is_loopback(host: str) -> bool:
    raw = (host or "").strip().lower()
    if raw in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(raw.strip("[]")).is_loopback
    except ValueError:
        return False


def validate_bind_ip(ip: str, *, appliance: bool = False, mgmt_ip: str | None = None) -> str:
    """Farm default: refuse Amastan .78/.79. Appliance: accept data IP, refuse mgmt + wildcards."""
    host = (ip or "").strip()
    if not host:
        raise BindError("GOBLIN_BIND_IP is required")
    if host in WILDCARD_BINDS:
        raise BindError("GOBLIN_BIND_IP must not be 0.0.0.0 or ::")
    if appliance:
        mgmt = (mgmt_ip or "").strip()
        if mgmt and host == mgmt:
            raise BindError("public bind must not be the management address")
        if _is_loopback(host):
            raise BindError("public bind must not be loopback")
        return host
    if host in AMASTAN_LAB_IPS:
        raise BindError("GOBLIN_BIND_IP must not be an Amastan lab IP (.78 / .79)")
    return host


def validate_appliance_public_ip(ip: str, *, mgmt_ip: str | None = None) -> str:
    """Session publish / Caddy listener on SWG_DATA_IP."""
    return validate_bind_ip(ip, appliance=True, mgmt_ip=mgmt_ip)