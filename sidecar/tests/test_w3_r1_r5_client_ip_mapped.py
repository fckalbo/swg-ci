"""W3-R1 round 5 (P2): IPv4-mapped IPv6 addresses normalise to the IPv4 string.

Token binding, rate limits and appeals compare the stored address to the caller's: a mint with
``10.0.0.8`` must match a request that arrives as ``::ffff:10.0.0.8``.
"""

from __future__ import annotations

import pytest
from starlette.requests import Request

from sidecar.app import config as config_mod
from sidecar.app.http_client_ip import _parse_ip, client_ip_for_rate_limit


@pytest.mark.parametrize(
    "raw,want",
    [
        ("10.0.0.8", "10.0.0.8"),
        ("::ffff:10.0.0.8", "10.0.0.8"),
        ("::ffff:a00:8", "10.0.0.8"),
        ("[::ffff:10.0.0.8]", "10.0.0.8"),
        ("2001:db8::1", "2001:db8::1"),
        ("::1", "::1"),
    ],
)
def test_parse_ip_normalises_ipv4_mapped(raw: str, want: str) -> None:
    assert _parse_ip(raw) == want


def test_rate_limit_peer_ipv4_mapped_matches_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/appeal/rbi/launch/x/status",
        "headers": [],
        "client": ("::ffff:10.0.0.8", 12345),
        "server": ("test", 8002),
        "scheme": "https",
        "query_string": b"",
        "root_path": "",
    }
    assert client_ip_for_rate_limit(Request(scope)) == "10.0.0.8"


def test_trusted_xff_ipv4_mapped_normalises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.5")
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/appeal",
        "headers": [(b"x-forwarded-for", b"::ffff:10.0.0.8")],
        "client": ("10.0.0.5", 12345),
        "server": ("test", 80),
        "scheme": "http",
        "query_string": b"",
        "root_path": "",
    }
    assert client_ip_for_rate_limit(Request(scope)) == "10.0.0.8"
