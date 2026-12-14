"""Management vs data role picking for Settings hydration."""

from __future__ import annotations

import ipaddress

from sidecar.app.models.network_host import (
    HostInterfaceIpv4Config,
    HostInterfaceStatusResponse,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
    PlaneIsolationView,
)
from sidecar.app import config as config_mod
from sidecar.app.network_roles import (
    overlay_desired_management_role,
    overlay_interface_management_role,
    overlay_isolation_role_addrs,
    pick_management_ipv4,
)


def test_pick_prefers_mgmt_role_over_first_ipv4() -> None:
    addrs = [
        {"address": "192.168.122.79", "prefix_length": 24, "dynamic": False},
        {"address": "192.168.122.78", "prefix_length": 24, "dynamic": True},
    ]
    picked = pick_management_ipv4(addrs, mgmt_ip="192.168.122.78", data_ip="192.168.122.79")
    assert picked is not None
    assert picked["address"] == "192.168.122.78"


def test_pick_prefers_dhcp_sibling_without_env() -> None:
    addrs = [
        {"address": "10.0.0.2", "prefix_length": 24, "dynamic": False},
        {"address": "10.0.0.1", "prefix_length": 24, "dynamic": True},
    ]
    picked = pick_management_ipv4(addrs)
    assert picked is not None
    assert picked["address"] == "10.0.0.1"


def test_overlay_interface_uses_mgmt_env(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "192.168.122.79")
    status = HostInterfaceStatusResponse(
        interface="enp1s0",
        ipv4=HostInterfaceIpv4Config(address="192.168.122.79", prefix_length=24, gateway="192.168.122.1"),
        ipv4s=[
            HostInterfaceIpv4Config(address="192.168.122.79", prefix_length=24, gateway="192.168.122.1"),
            HostInterfaceIpv4Config(address="192.168.122.78", prefix_length=24, gateway="192.168.122.1"),
        ],
    )
    over = overlay_interface_management_role(status)
    assert str(over.ipv4.address) == "192.168.122.78"


def test_overlay_desired_moves_data_role_out_of_management(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "192.168.122.79")
    doc = NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="enp1s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("192.168.122.79"),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("192.168.122.1"),
            ),
        ),
        data=None,
        plane_isolation="linked",
    )
    over = overlay_desired_management_role(doc)
    assert str(over.management.ipv4.address) == "192.168.122.78"
    assert over.data is None


def test_overlay_isolation_shows_both_roles_when_ip2_off(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "192.168.122.79")
    view = PlaneIsolationView(
        mode="linked",
        can_isolate=False,
        cannot_isolate_reason="Isolated requires a distinct data interface",
        management_interface="enp1s0",
        data_enabled=False,
        management_address="192.168.122.79",
        data_address=None,
        management_prefixes=["192.168.122.79/32", "192.168.122.79/24"],
        source="desired",
    )
    over = overlay_isolation_role_addrs(view)
    assert over.management_address == "192.168.122.78"
    assert over.data_address == "192.168.122.79"
    assert over.data_enabled is False
    assert over.can_isolate is False
