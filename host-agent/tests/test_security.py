"""Security validators for host-agent."""

import ipaddress

import pytest
from pydantic import ValidationError

from swg_host_agent.models import InterfaceDesiredConfig, NetworkDesiredDocument
from swg_host_agent.security import check_mutation_rate_limit, check_request_rate_limit, validate_payload_size


def test_reject_oversized_payload() -> None:
    with pytest.raises(ValueError):
        validate_payload_size(b"x" * 40000)


def test_dns_rejects_shell_chars() -> None:
    with pytest.raises(ValidationError):
        InterfaceDesiredConfig(
            interface="enp1s0",
            dhcp4=True,
            dns=["8.8.8.8; rm -rf /"],
        )


def test_mutation_rate_limit() -> None:
  # Reset by importing fresh module state - use sequential calls within window
    import swg_host_agent.security as sec

    sec._rate_timestamps.clear()
    for _ in range(10):
        check_mutation_rate_limit()
    with pytest.raises(PermissionError):
        check_mutation_rate_limit()
    sec._rate_timestamps.clear()


def test_request_rate_limit() -> None:
    import swg_host_agent.security as sec

    sec._request_rate_timestamps.clear()
    for _ in range(60):
        check_request_rate_limit()
    with pytest.raises(PermissionError):
        check_request_rate_limit()
    sec._request_rate_timestamps.clear()


def test_mgmt_requires_gateway_when_static() -> None:
    with pytest.raises(ValidationError):
        NetworkDesiredDocument(
            management=InterfaceDesiredConfig(
                interface="enp1s0",
                ipv4={
                    "address": str(ipaddress.IPv4Address("10.0.0.1")),
                    "prefix_length": 24,
                },
            ),
        )
