"""Tests for network desired document validation."""

import ipaddress

import pytest
from pydantic import ValidationError

from swg_host_agent.models import (
    DataInterfaceDesiredConfig,
    HostInterfaceIpv4Config,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
)


def test_dual_nic_static_desired_valid() -> None:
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
    assert doc.management.interface == "enp1s0"
    assert doc.data is not None
    assert doc.data.enabled is True


def test_mgmt_static_requires_gateway() -> None:
    with pytest.raises(ValidationError):
        NetworkDesiredDocument(
            management=InterfaceDesiredConfig(
                interface="enp1s0",
                ipv4=HostInterfaceIpv4Config(
                    address=ipaddress.IPv4Address("10.0.1.50"),
                    prefix_length=24,
                ),
            ),
        )


def test_data_rejects_default_route() -> None:
    with pytest.raises(ValidationError):
        NetworkDesiredDocument(
            management=InterfaceDesiredConfig(
                interface="enp1s0",
                dhcp4=True,
            ),
            data=DataInterfaceDesiredConfig(
                interface="enp2s0",
                routes=[{"to": "0.0.0.0/0", "via": "10.10.0.1"}],
            ),
        )


def test_distinct_interfaces_required() -> None:
    with pytest.raises(ValidationError):
        NetworkDesiredDocument(
            management=InterfaceDesiredConfig(
                interface="enp1s0",
                dhcp4=True,
            ),
            data=DataInterfaceDesiredConfig(
                interface="enp1s0",
                dhcp4=True,
            ),
        )


def test_v1_json_defaults_to_linked() -> None:
    doc = NetworkDesiredDocument.model_validate(
        {
            "schema_version": 1,
            "management": {"interface": "enp1s0", "dhcp4": True},
        }
    )
    assert doc.plane_isolation == "linked"
    assert doc.schema_version == 2


def test_isolated_requires_data_nic() -> None:
    with pytest.raises(ValidationError, match="distinct data interface"):
        NetworkDesiredDocument(
            management=InterfaceDesiredConfig(interface="enp1s0", dhcp4=True),
            plane_isolation="isolated",
        )


def test_isolated_dual_nic_valid() -> None:
    doc = NetworkDesiredDocument(
        management=InterfaceDesiredConfig(interface="enp1s0", dhcp4=True),
        data=DataInterfaceDesiredConfig(interface="enp2s0", dhcp4=True),
        plane_isolation="isolated",
    )
    assert doc.plane_isolation == "isolated"
