"""Physical NIC discovery via ip(8)."""

from __future__ import annotations

import json
import subprocess

from .models import InterfaceSummary


def discover_interfaces() -> list[InterfaceSummary]:
    proc = subprocess.run(
        ["ip", "-j", "link", "show"],
        check=True,
        capture_output=True,
        text=True,
    )
    links = json.loads(proc.stdout)
    out: list[InterfaceSummary] = []
    for link in links:
        name = str(link.get("ifname", ""))
        if not name or name == "lo":
            continue
        if "@" in name:
            continue
        if not (name.startswith("en") or name.startswith("eth") or name.startswith("ens")):
            continue
        mac = link.get("address")
        oper = link.get("operstate")
        out.append(InterfaceSummary(name=name, mac=mac, operstate=oper))
    out.sort(key=lambda x: x.name)
    return out


def primary_interface_name() -> str | None:
    ifaces = discover_interfaces()
    return ifaces[0].name if ifaces else None
