"""B-030: SSRF guard is_internal_or_reserved behavior."""

from __future__ import annotations

import socket
from unittest.mock import patch

from sidecar.app.classifier_utils import is_internal_or_reserved


def test_literal_private_ip_blocked() -> None:
    assert is_internal_or_reserved("http://10.0.0.1/path") is True


def test_public_hostname_allowed_when_dns_public() -> None:
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    ):
        assert is_internal_or_reserved("http://example.com/path") is False


def test_dns_failure_fail_closed() -> None:
    with patch("sidecar.app.classifier_utils.socket.getaddrinfo", side_effect=socket.gaierror):
        assert is_internal_or_reserved("http://missing.test/path") is True



def test_www_alias_hosts_folds_www_and_apex() -> None:
    from sidecar.app.classifier_utils import www_alias_hosts

    assert www_alias_hosts("facebook.com") == ["facebook.com", "www.facebook.com"]
    assert www_alias_hosts("www.facebook.com") == ["www.facebook.com", "facebook.com"]
    assert www_alias_hosts("m.facebook.com") == ["m.facebook.com", "www.m.facebook.com"]
    assert www_alias_hosts("www.com") == ["www.com"]
    assert www_alias_hosts("8.8.8.8") == ["8.8.8.8"]
