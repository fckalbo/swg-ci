"""S-5 SSRF guard: global-only peers, metadata endpoints, mixed DNS, appliance role IPs."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from sidecar.app import classifier_utils as cu
from sidecar.app import config as config_mod


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/meta",
        "http://100.100.100.200/latest",
        "http://[fd00:ec2::254]/",
    ],
)
def test_ssrf_blocked_literal_urls(url: str) -> None:
    assert cu.is_internal_or_reserved(url) is True
    assert cu.build_pinned_page_fetch_request(url) is None


@pytest.mark.parametrize(
    "resolved_ip",
    ["169.254.169.254", "100.100.100.200", "fd00:ec2::254"],
)
def test_ssrf_blocked_resolved_addresses(resolved_ip: str) -> None:
    family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[(family, socket.SOCK_STREAM, 6, "", (resolved_ip, 80))],
    ):
        assert cu.is_internal_or_reserved("http://cloud-meta.example/") is True


def test_mixed_public_and_private_dns_answer_refused() -> None:
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.50", 80)),
        ],
    ):
        assert cu.is_internal_or_reserved("http://split-dns.example/") is True


def test_swga_appliance_role_ips_refused_literal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "8.8.4.4")
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "8.8.8.8")
    assert cu.is_internal_or_reserved("http://8.8.4.4/admin") is True
    assert cu.is_internal_or_reserved("http://8.8.8.8/") is True


def test_swga_appliance_role_ips_refused_via_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "8.8.4.4")
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.4.4", 443))],
    ):
        assert cu.is_internal_or_reserved("https://appliance-data.example/") is True


@pytest.mark.parametrize(
    "url",
    [
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[64:ff9b::7f00:1]/",
        "http://[64:ff9b::a00:5]/",
    ],
)
def test_ssrf_blocked_nat64_literal_urls(url: str) -> None:
    assert cu.is_internal_or_reserved(url) is True
    assert cu.build_pinned_page_fetch_request(url) is None


@pytest.mark.parametrize(
    "resolved_ip",
    ["64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a00:5"],
)
def test_ssrf_blocked_nat64_resolved_addresses(resolved_ip: str) -> None:
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (resolved_ip, 80, 0, 0))],
    ):
        assert cu.is_internal_or_reserved("http://nat64-bypass.example/") is True


_NAT64_LU48 = "64:ff9b:1:a9fe:a9:fe00:808:808"


def test_ssrf_blocked_nat64_local_use_48_literal() -> None:
    url = f"http://[{_NAT64_LU48}]/"
    assert cu.is_internal_or_reserved(url) is True
    assert cu.build_pinned_page_fetch_request(url) is None


def test_ssrf_blocked_nat64_local_use_48_resolved() -> None:
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (_NAT64_LU48, 80, 0, 0)),
        ],
    ):
        assert cu.is_internal_or_reserved("http://nat64-lu48.example/") is True


@pytest.mark.parametrize(
    "url",
    ["http://224.0.0.1/", "http://[ff02::1]/"],
)
def test_ssrf_blocked_multicast_literal_urls(url: str) -> None:
    assert cu.is_internal_or_reserved(url) is True
    assert cu.build_pinned_page_fetch_request(url) is None


def test_https_ipv6_literal_host_header_no_sni() -> None:
    pinned = cu.build_pinned_page_fetch_request("https://[2001:4860:4860::8888]/path")
    assert pinned is not None
    _url, headers, extensions = pinned
    assert headers["Host"] == "[2001:4860:4860::8888]"
    assert "sni_hostname" not in extensions
