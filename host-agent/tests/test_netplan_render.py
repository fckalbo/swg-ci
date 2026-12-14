"""Tests for netplan YAML rendering."""

import ipaddress

from swg_host_agent.models import (
    DataInterfaceDesiredConfig,
    HostInterfaceIpv4Config,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
)
from swg_host_agent.netplan_render import render_netplan


def test_render_dual_nic_static() -> None:
    doc = NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="enp1s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.0.1.50"),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("10.0.1.1"),
            ),
            dns=["10.0.1.2"],
        ),
        data=DataInterfaceDesiredConfig(
            interface="enp2s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.10.0.2"),
                prefix_length=24,
            ),
            routes=[{"to": "10.10.0.0/16", "via": "10.10.0.1"}],
        ),
    )
    yaml_text = render_netplan(doc)
    assert "enp1s0:" in yaml_text
    assert "10.0.1.50/24" in yaml_text
    assert "to: default" in yaml_text
    assert "enp2s0:" in yaml_text
    assert "10.10.0.2/24" in yaml_text
    assert "10.10.0.0/16" in yaml_text
    assert "0.0.0.0/0" not in yaml_text


def test_render_single_nic_only() -> None:
    doc = NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="ens160",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("192.168.56.10"),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("192.168.56.1"),
            ),
        ),
        data=None,
    )
    yaml_text = render_netplan(doc)
    assert "ens160:" in yaml_text
    assert "enp2s0" not in yaml_text
