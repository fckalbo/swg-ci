"""Appliance hop TLS listener: single address on goblin-hop, never wildcard or sessions IP."""

from __future__ import annotations

import ipaddress
import socket

from .bind import WILDCARD_BINDS, BindError


def assert_ip_on_local_interface(ip: str) -> str:
    host = (ip or "").strip()
    if not host or host in WILDCARD_BINDS:
        raise BindError("hop listen IP must be set and not a wildcard")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise BindError(f"invalid hop listen IP: {host}") from exc
    if addr.is_loopback or addr.is_unspecified:
        raise BindError("hop listen IP must not be loopback or unspecified")
    try:
        probe = socket.socket(socket.AF_INET if addr.version == 4 else socket.AF_INET6, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((host, 0))
        probe.close()
    except OSError as exc:
        raise BindError(f"hop listen IP {host} is not bound on a local interface") from exc
    return host


def appliance_hop_listen_host(settings: object) -> str:
    """Return the only TCP hop address; refuses wildcard and sessions-side IP."""
    from .settings import Settings

    s: Settings = settings  # type: ignore[assignment]
    hop_ip = (getattr(s, "goblin_hop_control_ip", None) or "").strip()
    if not hop_ip:
        raise BindError("GOBLIN_HOP_CONTROL_IP is required in appliance mode")
    sessions_ip = (getattr(s, "goblin_control_sessions_ip", None) or "").strip()
    if sessions_ip and hop_ip == sessions_ip:
        raise BindError("hop listen IP must not equal GOBLIN_CONTROL_SESSIONS_IP")
    return assert_ip_on_local_interface(hop_ip)