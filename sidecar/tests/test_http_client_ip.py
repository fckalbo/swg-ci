"""Trusted client IP extraction (appeals/login rate limits)."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from starlette.requests import Request

from sidecar.app import config as config_mod
from sidecar.app.http_client_ip import client_ip_for_rate_limit, validate_trust_proxy_config


def _request(
    *,
    peer: str = "203.0.113.10",
    headers: dict[str, str] | None = None,
) -> Request:
    hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/appeal",
        "headers": hdrs,
        "client": (peer, 12345),
        "server": ("test", 80),
        "scheme": "http",
        "query_string": b"",
        "root_path": "",
    }
    return Request(scope)


def test_rate_limit_ignores_xff_when_proxy_trust_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spoofed X-Forwarded-For is ignored unless TRUST_PROXY_CLIENT_IP is enabled."""
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    req = _request(peer="10.0.0.5", headers={"X-Forwarded-For": "1.2.3.4, 5.6.7.8"})
    assert client_ip_for_rate_limit(req) == "10.0.0.5"


def test_rate_limit_uses_rightmost_xff_from_trusted_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    """When peer is trusted, use rightmost XFF hop (proxy-appended client IP)."""
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.5")
    req = _request(peer="10.0.0.5", headers={"X-Forwarded-For": "1.2.3.4, 198.51.100.20"})
    assert client_ip_for_rate_limit(req) == "198.51.100.20"


def test_rate_limit_envoy_external_address(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prefer x-envoy-external-address when peer is trusted."""
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.5")
    req = _request(
        peer="10.0.0.5",
        headers={
            "X-Forwarded-For": "1.2.3.4",
            "x-envoy-external-address": "203.0.113.44",
        },
    )
    assert client_ip_for_rate_limit(req) == "203.0.113.44"


def test_validate_trust_proxy_disabled_is_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    validate_trust_proxy_config()


def test_validate_trust_proxy_requires_peers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "")
    with pytest.raises(RuntimeError, match="empty"):
        validate_trust_proxy_config()


def test_validate_trust_proxy_rejects_wildcards(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.0/8")
    with pytest.raises(RuntimeError, match="CIDR"):
        validate_trust_proxy_config()


def test_validate_trust_proxy_rejects_unspecified(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "0.0.0.0")
    with pytest.raises(RuntimeError, match="unsafe"):
        validate_trust_proxy_config()


def test_validate_trust_proxy_accepts_discrete_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.5, 203.0.113.1")
    validate_trust_proxy_config()


def test_haproxy_peer_on_classify_8000_trusts_xff_for_appeal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """pf15-B: HAProxy :8443 /appeal* lands on classify :8000; still trust TRUSTED_TLS_PROXY_IPS.

    Port alone is no longer the signal — the immediate peer is HAProxy either way.
    """
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.8")  # Envoy
    monkeypatch.setattr(config_mod, "TRUSTED_TLS_PROXY_IPS", "10.0.0.5", raising=False)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)

    hdrs = [(b"x-forwarded-for", b"198.51.100.20")]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/appeal",
        "headers": hdrs,
        "client": ("10.0.0.5", 12345),
        "server": ("sidecar", 8000),
        "scheme": "http",
        "query_string": b"",
        "root_path": "",
    }
    assert client_ip_for_rate_limit(Request(scope)) == "198.51.100.20"
    # Still ignore a forged x-envoy-external-address on the HAProxy hop.
    scope2 = {
        **scope,
        "headers": [
            (b"x-forwarded-for", b"198.51.100.20"),
            (b"x-envoy-external-address", b"6.6.6.6"),
        ],
    }
    assert client_ip_for_rate_limit(Request(scope2)) == "198.51.100.20"
