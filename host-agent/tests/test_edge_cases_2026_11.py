"""Backend audit 2026-11: wrong-gateway and DNS edge cases on a real customer LAN.

``xfail(strict=True)`` marks a known bug (ID from backend-audit.md); it XPASSes once fixed.
"""

import ipaddress

import pytest
from pydantic import ValidationError

from swg_host_agent.models import HostInterfaceIpv4Config, InterfaceDesiredConfig


def _ipv4(addr: str, prefix: int, gw: str | None) -> HostInterfaceIpv4Config:
    return HostInterfaceIpv4Config(
        address=ipaddress.IPv4Address(addr),
        prefix_length=prefix,
        gateway=ipaddress.IPv4Address(gw) if gw else None,
    )


@pytest.mark.parametrize(
    "dns",
    ["1.1.1.1; reboot", "dns.corp.local", "1.1.1.1\nnameservers:", "$(id)", "1.1.1.1 8.8.8.8"],
)
def test_dns_rejects_names_and_injection(dns: str) -> None:
    with pytest.raises(ValidationError):
        InterfaceDesiredConfig(interface="enp1s0", ipv4=_ipv4("10.0.1.50", 24, "10.0.1.1"), dns=[dns])


def test_dns_accepts_ipv6_and_skips_blank() -> None:
    cfg = InterfaceDesiredConfig(
        interface="enp1s0", ipv4=_ipv4("10.0.1.50", 24, "10.0.1.1"), dns=["2001:db8::53", " ", "10.0.1.2"]
    )
    assert cfg.dns == ["2001:db8::53", "10.0.1.2"]


def test_prefix_zero_rejected() -> None:
    with pytest.raises(ValidationError):
        _ipv4("10.0.1.50", 0, None)


@pytest.mark.xfail(strict=True, reason="BE-H04: gateway outside the subnet is accepted")
def test_gateway_outside_subnet_rejected() -> None:
    with pytest.raises(ValidationError):
        _ipv4("10.0.1.50", 24, "192.168.1.1")


@pytest.mark.xfail(strict=True, reason="BE-H04: gateway equal to the appliance address is accepted")
def test_gateway_equal_to_address_rejected() -> None:
    with pytest.raises(ValidationError):
        _ipv4("10.0.1.50", 24, "10.0.1.50")
