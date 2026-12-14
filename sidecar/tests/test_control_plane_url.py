"""control_plane_url emit + validation (never request Host, never admin plane)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from pydantic import ValidationError

from sidecar.app import config as config_mod
from sidecar.app.control_plane_url import validate_control_plane_url
from sidecar.app.models.network_host import ClientGatewayPutRequest
from sidecar.app.pilot import desired_state as ds


class _License:
    def has_feature(self, _feature) -> bool:
        return False


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("", "empty"),
        ("ftp://192.168.122.79:8010", "scheme"),
        ("http://user:pass@192.168.122.79:8010", "userinfo"),
        ("http://192.168.122.78:8010", "forbidden_host"),
        ("http://192.168.122.79:8080", "forbidden_port"),
        ("http://192.168.122.79:8010/extra", "path"),
        ("http://192.168.122.79:8010?x=1", "extra"),
        ("not-a-url", "scheme"),
    ],
)
def test_validate_rejects(raw: str, reason: str, monkeypatch: pytest.MonkeyPatch) -> None:
    if reason == "forbidden_host" and "192.168.122.78" in raw:
        monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    normalized, got = validate_control_plane_url(raw)
    assert normalized == ""
    assert got == reason


def test_validate_accepts_https_8443() -> None:
    normalized, reason = validate_control_plane_url("https://192.168.122.79:8443/")
    assert reason == ""
    assert normalized == "https://192.168.122.79:8443"


def test_validate_accepts_http_8010() -> None:
    normalized, reason = validate_control_plane_url("http://192.168.122.79:8010")
    assert reason == ""
    assert normalized == "http://192.168.122.79:8010"


def test_resolve_prefers_redis_over_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "PILOT_CONTROL_PLANE_URL", "http://10.0.0.2:8010")
    assert ds.resolve_control_plane_url("http://10.0.0.1:8010") == "http://10.0.0.1:8010"


def test_resolve_env_when_redis_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "PILOT_CONTROL_PLANE_URL", "http://10.0.0.2:8010")
    assert ds.resolve_control_plane_url("") == "http://10.0.0.2:8010"


def test_resolve_empty_when_both_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "PILOT_CONTROL_PLANE_URL", "")
    assert ds.resolve_control_plane_url("") == ""


def test_resolve_rejected_redis_emits_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "PILOT_CONTROL_PLANE_URL", "http://10.0.0.2:8010")
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    assert ds.resolve_control_plane_url("http://192.168.122.78:8080") == ""


def test_resolve_fail_closed_appliance_mode_without_mgmt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "")
    monkeypatch.setattr(config_mod, "PILOT_CONTROL_PLANE_URL", "http://10.0.0.2:8010")
    assert ds.resolve_control_plane_url("") == ""


async def _stub_build(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material",
        lambda: {"ca_fingerprint": "aa", "ca_cert_pem": "PEM"},
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)


@pytest.mark.asyncio
async def test_build_desired_state_emits_env_url(monkeypatch: pytest.MonkeyPatch) -> None:
    await _stub_build(monkeypatch)
    monkeypatch.setattr(ds.config, "PILOT_CONTROL_PLANE_URL", "http://192.0.2.10:8010")
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "192.0.2.10")
    body = await ds.build_desired_state("global", "dev-1")
    assert body["control_plane_url"] == "http://192.0.2.10:8010"
    assert body["network"]["http_port"] == 80
    assert "Host" not in body
    assert body["control_plane_url"] != body["network"]["gateway_host"]


@pytest.mark.asyncio
async def test_build_desired_state_rejects_admin_plane(monkeypatch: pytest.MonkeyPatch) -> None:
    await _stub_build(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    monkeypatch.setattr(ds.config, "PILOT_CONTROL_PLANE_URL", "http://192.168.122.78:8080")
    body = await ds.build_desired_state("global", "dev-1")
    assert body["control_plane_url"] == ""
    assert "version" in body


def test_put_model_rejects_admin_plane_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "192.168.122.78")
    with pytest.raises(ValidationError):
        ClientGatewayPutRequest(
            gateway_host="192.168.122.79",
            control_plane_url="http://192.168.122.78:8080",
        )


def test_put_model_accepts_data_plane_url() -> None:
    body = ClientGatewayPutRequest(
        gateway_host="192.168.122.79",
        control_plane_url="http://192.168.122.79:8010/",
    )
    assert body.control_plane_url == "http://192.168.122.79:8010"


def test_desired_state_never_echoes_request_host() -> None:
    import inspect

    src = inspect.getsource(ds.get_desired_state) + inspect.getsource(ds.build_desired_state)
    assert "X-Forwarded-Host" not in src
    assert "X-Forwarded-Proto" not in src
    assert "request.headers" not in src
    assert "request.url" not in src
