"""Appliance session network IPAM checks."""

from __future__ import annotations

import ipaddress


def validate_hop_proxy_ip(*, hop_subnet: str, hop_control_ip: str, hop_proxy_ip: str) -> str:
    """Fixed address for goblin-proxy on the internal hop network (route probes from control)."""
    net = ipaddress.ip_network(hop_subnet.strip(), strict=False)
    proxy = ipaddress.ip_address(hop_proxy_ip.strip())
    ctrl = ipaddress.ip_address(hop_control_ip.strip())
    if proxy not in net:
        raise ValueError(f"GOBLIN_HOP_PROXY_IP {proxy} must lie in {net}")
    if proxy == ctrl:
        raise ValueError("GOBLIN_HOP_PROXY_IP must differ from GOBLIN_HOP_CONTROL_IP")
    return str(proxy)


def validate_session_ip_layout(
    *,
    subnet: str,
    ip_range: str,
    proxy_ip: str,
    control_sessions_ip: str,
) -> None:
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    pool = ipaddress.ip_network(ip_range.strip(), strict=False)
    if not pool.subnet_of(net):
        raise ValueError(f"GOBLIN_SESSION_IP_RANGE {ip_range!r} must be inside {subnet!r}")
    for label, ip_s in (("proxy", proxy_ip), ("control_sessions", control_sessions_ip)):
        ip = ipaddress.ip_address(ip_s.strip())
        if ip not in net:
            raise ValueError(f"{label} IP {ip_s!r} must be inside session subnet {subnet!r}")
        if ip in pool:
            raise ValueError(
                f"{label} IP {ip_s!r} must be outside dynamic pool {ip_range!r} (fixed service address)"
            )