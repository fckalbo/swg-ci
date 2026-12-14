"""Read live interface IPv4 configuration."""

from __future__ import annotations

import json
import os
import subprocess

from .models import HostInterfaceIpv4Config
from .nics import primary_interface_name


def pick_management_ipv4(
    addrs: list[dict],
    *,
    mgmt_ip: str = "",
    data_ip: str = "",
) -> dict | None:
    """Prefer the management-role address when a NIC has more than one IPv4."""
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


def _inet_addrs(addr_info: list) -> list[dict]:
    out: list[dict] = []
    for info in addr_info:
        if info.get("family") != "inet":
            continue
        local = info.get("local")
        prefix = info.get("prefixlen")
        if not local or prefix is None:
            continue
        out.append(
            {
                "address": local,
                "prefix_length": int(prefix),
                "dynamic": bool(info.get("dynamic")),
            }
        )
    return out


def read_interface_status(interface: str | None = None) -> dict:
    iface = interface or primary_interface_name() or "—"
    result = {
        "interface": iface,
        "dhcp4": False,
        "dhcp6": False,
        "ipv4": None,
        "ipv4s": [],
        "ipv6": None,
        "agent_reachable": True,
        "source": "host-agent",
    }
    if iface == "—":
        return result

    proc = subprocess.run(
        ["ip", "-j", "-4", "addr", "show", iface],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return result

    entries = json.loads(proc.stdout or "[]")
    if not entries:
        return result

    addr_info = entries[0].get("addr_info") or []
    addrs = _inet_addrs(addr_info)
    gw = _default_gateway()
    ipv4s = []
    for addr in addrs:
        ipv4s.append(
            HostInterfaceIpv4Config(
                address=addr["address"],
                prefix_length=addr["prefix_length"],
                gateway=gw,
            ).model_dump(mode="json")
        )
    result["ipv4s"] = ipv4s

    picked = pick_management_ipv4(
        addrs,
        mgmt_ip=os.getenv("SWG_MGMT_IP", ""),
        data_ip=os.getenv("SWG_DATA_IP", ""),
    )
    if picked:
        result["ipv4"] = HostInterfaceIpv4Config(
            address=picked["address"],
            prefix_length=int(picked["prefix_length"]),
            gateway=gw,
        ).model_dump(mode="json")
        result["dhcp4"] = bool(picked.get("dynamic"))
    return result


def _default_gateway() -> str | None:
    proc = subprocess.run(
        ["ip", "-j", "route", "show", "default"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    routes = json.loads(proc.stdout)
    if not routes:
        return None
    via = routes[0].get("gateway")
    return str(via) if via else None
