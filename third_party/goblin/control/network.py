"""Dedicated Docker bridge network for session containers."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Any

SESSION_BRIDGE_NAME = "goblin-sess0"
PROXY_BRIDGE_NAME = "goblin-proxy0"

# Docker: --ip-range / IPAM IPRange must be a valid CIDR aligned on its own prefix
# (see https://docs.docker.com/engine/network/drivers/bridge/#ip-address-management-ipam).
logger = logging.getLogger(__name__)


def networks_list_exact(client: Any, name: str) -> list[Any]:
    """Docker names= filter is substring; keep only exact name matches."""
    want = (name or "").strip()
    if not want:
        return []
    return [n for n in client.networks.list(names=[want]) if getattr(n, "name", None) == want]


def network_get_exact(client: Any, name: str) -> Any | None:
    want = (name or "").strip()
    if not want:
        return None
    matches = networks_list_exact(client, want)
    if matches:
        return matches[0]
    try:
        net = client.networks.get(want)
    except Exception:
        return None
    if getattr(net, "name", None) != want:
        return None
    return net


@dataclass(frozen=True)
class SessionNetworkStatus:
    ok: bool
    migration_required: bool = False
    message: str = ""
    command: str = ""


def validate_session_subnet(subnet: str) -> str:
    """Subnet must be private and must not overlap the Amastan lab LAN."""
    raw = (subnet or "").strip()
    net = ipaddress.ip_network(raw, strict=False)
    if not net.is_private:
        raise ValueError(f"GOBLIN_SESSION_SUBNET must be a private range, not {net}")
    lab = ipaddress.ip_network("192.168.122.0/24")
    if net.overlaps(lab):
        raise ValueError("GOBLIN_SESSION_SUBNET must not overlap 192.168.122.0/24")
    return str(net)


def validate_proxy_ip(subnet: str, proxy_ip: str) -> str:
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    addr = ipaddress.ip_address(proxy_ip.strip())
    if addr not in net:
        raise ValueError(f"GOBLIN_PROXY_IP {addr} must lie in {net}")
    return str(addr)


def session_alloc_network(subnet: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Largest aligned block in the upper half of the subnet (Docker-compatible CIDR)."""
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    if net.prefixlen >= 31:
        raise ValueError("GOBLIN_SESSION_SUBNET too small for proxy + session IPRange")
    half = net.num_addresses // 2
    return ipaddress.ip_network((int(net.network_address) + half, net.prefixlen + 1), strict=False)


def session_container_ip_range(subnet: str, proxy_ip: str) -> str:
    """Return Docker IPAM IPRange (aligned CIDR in upper half of subnet)."""
    alloc = session_alloc_network(subnet)
    validate_proxy_and_gateway_not_in_alloc(subnet, proxy_ip, alloc)
    return str(alloc)


def default_bridge_gateway(subnet: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    return net.network_address + 1


def validate_proxy_and_gateway_not_in_alloc(
    subnet: str,
    proxy_ip: str,
    alloc: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None,
) -> None:
    alloc = alloc or session_alloc_network(subnet)
    proxy = ipaddress.ip_address(proxy_ip.strip())
    gw = default_bridge_gateway(subnet)
    if proxy in alloc:
        raise ValueError(
            f"GOBLIN_PROXY_IP {proxy} lies inside session IPRange {alloc}; choose an address outside {alloc}"
        )
    if gw in alloc:
        raise ValueError(
            f"bridge gateway {gw} lies inside session IPRange {alloc}; resize subnet or proxy placement"
        )


def proxy_inside_alloc(subnet: str, proxy_ip: str) -> bool:
    try:
        validate_proxy_and_gateway_not_in_alloc(subnet, proxy_ip)
        return False
    except ValueError:
        return True


def _pool_has_ip_range(attrs: dict[str, Any]) -> bool:
    configs = (attrs.get("IPAM") or {}).get("Config") or []
    for cfg in configs:
        if (cfg or {}).get("IPRange"):
            return True
    return False


def _expected_ip_range(attrs: dict[str, Any], expected: str) -> bool:
    configs = (attrs.get("IPAM") or {}).get("Config") or []
    for cfg in configs:
        got = str((cfg or {}).get("IPRange") or "").strip()
        if got and got == expected:
            return True
    return False


def migration_command(network_name: str) -> str:
    return (
        f"scripts/g0-migrate-to-proxy.sh   # or: docker network rm {network_name} "
        f"&& python3 -m control  # recreates {network_name} with IPRange"
    )


def probe_session_network(
    client: Any,
    name: str,
    subnet: str,
    *,
    proxy_ip: str | None,
    proxy_enabled: bool,
) -> SessionNetworkStatus:
    """Check session Docker network; never raises for migration-needed state."""
    subnet = validate_session_subnet(subnet)
    net = network_get_exact(client, name)
    if net is None:
        return SessionNetworkStatus(ok=True)
    attrs = net.attrs or {}
    configs = (attrs.get("IPAM") or {}).get("Config") or []
    existing = str((configs[0] or {}).get("Subnet") or "").strip() if configs else ""
    if existing and existing != subnet:
        return SessionNetworkStatus(
            ok=False,
            migration_required=True,
            message=f"network {name!r} subnet {existing} != configured {subnet}",
            command=f"docker network rm {name} && python3 -m control",
        )
    if not proxy_enabled or not proxy_ip:
        options = attrs.get("Options") or {}
        icc = str(options.get("com.docker.network.bridge.enable_icc", "true")).lower()
        if icc not in {"false", "0", "no"}:
            return SessionNetworkStatus(
                ok=False,
                migration_required=True,
                message="session network needs migration (ICC still enabled; session-to-session must be dropped)",
                command=migration_command(name),
            )
        return SessionNetworkStatus(ok=True)
    try:
        validate_proxy_ip(subnet, proxy_ip)
        expected_range = session_container_ip_range(subnet, proxy_ip)
    except ValueError as exc:
        return SessionNetworkStatus(ok=False, migration_required=False, message=str(exc))
    if not _pool_has_ip_range(attrs):
        cmd = migration_command(name)
        logger.error(
            "session network %s missing IPRange (need %s for proxy). Run: %s",
            name,
            expected_range,
            cmd,
        )
        return SessionNetworkStatus(
            ok=False,
            migration_required=True,
            message="session network needs migration (missing Docker IPRange for proxy mode)",
            command=cmd,
        )
    if not _expected_ip_range(attrs, expected_range):
        return SessionNetworkStatus(
            ok=False,
            migration_required=True,
            message=f"session network IPRange does not match expected {expected_range}",
            command=migration_command(name),
        )
    # W3-R2 F-046: ICC must stay off; an upgraded bridge that still has ICC on needs recreate.
    options = attrs.get("Options") or {}
    icc = str(options.get("com.docker.network.bridge.enable_icc", "true")).lower()
    if icc not in {"false", "0", "no"}:
        return SessionNetworkStatus(
            ok=False,
            migration_required=True,
            message="session network needs migration (ICC still enabled; session-to-session must be dropped)",
            command=migration_command(name),
        )
    return SessionNetworkStatus(ok=True)


def ensure_session_network(
    client: Any,
    name: str,
    subnet: str,
    *,
    proxy_ip: str | None = None,
    require_ip_range: bool = False,
    bridge_name: str | None = None,
    labels: dict[str, str] | None = None,
) -> SessionNetworkStatus:
    """Create the session bridge if missing. Returns migration status when proxy needs IPRange."""
    subnet = validate_session_subnet(subnet)
    if proxy_ip:
        validate_proxy_ip(subnet, proxy_ip)
    import docker.types

    status = probe_session_network(client, name, subnet, proxy_ip=proxy_ip, proxy_enabled=bool(require_ip_range))
    if not status.ok:
        return status

    if network_get_exact(client, name) is not None:
        return SessionNetworkStatus(ok=True)

    ip_range = session_container_ip_range(subnet, proxy_ip) if proxy_ip else None
    pool = docker.types.IPAMPool(subnet=subnet, iprange=ip_range) if ip_range else docker.types.IPAMPool(subnet=subnet)
    ipam = docker.types.IPAMConfig(pool_configs=[pool])
    options = {
        "com.docker.network.bridge.enable_icc": "false",
        "com.docker.network.bridge.name": bridge_name or SESSION_BRIDGE_NAME,
    }
    create_kw: dict[str, Any] = {"driver": "bridge", "ipam": ipam, "options": options}
    if labels:
        create_kw["labels"] = labels
    client.networks.create(name, **create_kw)
    return SessionNetworkStatus(ok=True)


def ensure_proxy_network(client: Any, name: str, subnet: str) -> None:
    """Isolated bridge for the proxy container (control unix socket only)."""
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    if not net.is_private:
        raise ValueError("GOBLIN_PROXY_NETWORK_SUBNET must be private")
    import docker.types

    if network_get_exact(client, name) is not None:
        return
    ipam = docker.types.IPAMConfig(pool_configs=[docker.types.IPAMPool(subnet=str(net))])
    options = {"com.docker.network.bridge.name": PROXY_BRIDGE_NAME}
    client.networks.create(name, driver="bridge", ipam=ipam, options=options)