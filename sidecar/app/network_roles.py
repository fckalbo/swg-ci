"""Management vs data IPv4 roles (env + live addrs). Never hardcode lab octets."""

from __future__ import annotations

import ipaddress
from typing import Any

from . import config
from .models.network_host import (
    HostInterfaceIpv4Config,
    HostInterfaceStatusResponse,
    NetworkDesiredDocument,
    PlaneIsolationView,
)


def management_role_ip() -> str:
    return (getattr(config, "SWG_MGMT_IP", "") or "").strip()


def data_role_ip() -> str:
    return (getattr(config, "SWG_DATA_IP", "") or "").strip()


def pick_management_ipv4(
    addrs: list[dict[str, Any]],
    *,
    mgmt_ip: str = "",
    data_ip: str = "",
) -> dict[str, Any] | None:
    """Prefer the management-role address when a NIC has more than one IPv4.

    Linked labs often put the data-plane address first (static) and the
    management lease second (DHCP). First-IPv4-wins then maps management to
    the data role. Prefer SWG_MGMT_IP, then any non-data sibling, then DHCP.
    """
    if not addrs:
        return None
    mgmt_ip = (mgmt_ip or "").strip()
    data_ip = (data_ip or "").strip()
    if mgmt_ip:
        for addr in addrs:
            if str(addr.get("address") or "") == mgmt_ip:
                return addr
    siblings = [addr for addr in addrs if str(addr.get("address") or "") != data_ip] if data_ip else list(addrs)
    pool = siblings or list(addrs)
    if len(pool) > 1:
        for addr in pool:
            if addr.get("dynamic"):
                return addr
    return pool[0]


def _addr_dicts_from_status(status: HostInterfaceStatusResponse) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in status.ipv4s or []:
        out.append(
            {
                "address": str(item.address),
                "prefix_length": int(item.prefix_length),
                "gateway": str(item.gateway) if item.gateway else None,
            }
        )
    if not out and status.ipv4:
        out.append(
            {
                "address": str(status.ipv4.address),
                "prefix_length": int(status.ipv4.prefix_length),
                "gateway": str(status.ipv4.gateway) if status.ipv4.gateway else None,
            }
        )
    return out


def overlay_interface_management_role(status: HostInterfaceStatusResponse) -> HostInterfaceStatusResponse:
    """Rewrite ipv4 to the management role when siblings are present."""
    picked = pick_management_ipv4(
        _addr_dicts_from_status(status),
        mgmt_ip=management_role_ip(),
        data_ip=data_role_ip(),
    )
    if not picked:
        return status
    gw = picked.get("gateway") or (str(status.ipv4.gateway) if status.ipv4 and status.ipv4.gateway else None)
    ipv4 = HostInterfaceIpv4Config(
        address=ipaddress.IPv4Address(str(picked["address"])),
        prefix_length=int(picked["prefix_length"]),
        gateway=ipaddress.IPv4Address(gw) if gw else None,
    )
    return status.model_copy(update={"ipv4": ipv4})


def overlay_desired_management_role(doc: NetworkDesiredDocument) -> NetworkDesiredDocument:
    """When IP 2 is off, do not leave management.ipv4 pointing at the data role."""
    mgmt_ip = management_role_ip()
    data_ip = data_role_ip()
    if not mgmt_ip or doc.data and doc.data.enabled:
        return doc
    ipv4 = doc.management.ipv4
    if ipv4 is None:
        return doc
    current = str(ipv4.address)
    if current == mgmt_ip:
        return doc
    if data_ip and current == data_ip:
        new_ipv4 = ipv4.model_copy(update={"address": ipaddress.IPv4Address(mgmt_ip)})
        return doc.model_copy(update={"management": doc.management.model_copy(update={"ipv4": new_ipv4})})
    return doc


def overlay_isolation_role_addrs(view: PlaneIsolationView) -> PlaneIsolationView:
    """Linked same-NIC: show both role addresses without enabling Isolated."""
    if view.data_enabled:
        return view
    mgmt_ip = management_role_ip()
    data_ip = data_role_ip()
    updates: dict[str, Any] = {}
    if mgmt_ip:
        updates["management_address"] = mgmt_ip
        prefixes = [f"{mgmt_ip}/32"]
        for item in view.management_prefixes:
            if item not in prefixes:
                prefixes.append(item)
        updates["management_prefixes"] = prefixes
    if data_ip and data_ip != (updates.get("management_address") or view.management_address):
        updates["data_address"] = data_ip
    if not updates:
        return view
    return view.model_copy(update=updates)
