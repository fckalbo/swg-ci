"""Render netplan YAML from desired network intent."""

from __future__ import annotations

import yaml

from .models import DataInterfaceDesiredConfig, InterfaceDesiredConfig, NetworkDesiredDocument


def _mgmt_stanza(cfg: InterfaceDesiredConfig) -> dict:
    eth: dict = {"dhcp4": cfg.dhcp4, "dhcp6": False, "optional": False}
    if not cfg.dhcp4 and cfg.ipv4:
        addr = f"{cfg.ipv4.address}/{cfg.ipv4.prefix_length}"
        eth["addresses"] = [addr]
        if cfg.ipv4.gateway:
            eth["routes"] = [{"to": "default", "via": str(cfg.ipv4.gateway)}]
    if cfg.dns:
        eth["nameservers"] = {"addresses": list(cfg.dns)}
    return eth


def _data_stanza(cfg: DataInterfaceDesiredConfig) -> dict:
    eth: dict = {"dhcp4": cfg.dhcp4, "dhcp6": False, "optional": True}
    if not cfg.dhcp4 and cfg.ipv4:
        eth["addresses"] = [f"{cfg.ipv4.address}/{cfg.ipv4.prefix_length}"]
    if cfg.routes:
        eth["routes"] = [{"to": r.to, "via": str(r.via)} for r in cfg.routes]
    return eth


def render_netplan(doc: NetworkDesiredDocument) -> str:
    ethernets: dict = {doc.management.interface: _mgmt_stanza(doc.management)}
    if doc.data and doc.data.enabled:
        ethernets[doc.data.interface] = _data_stanza(doc.data)
    payload = {
        "network": {
            "version": 2,
            "renderer": "networkd",
            "ethernets": ethernets,
        }
    }
    return yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)
