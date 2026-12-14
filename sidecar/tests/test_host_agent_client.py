"""Host-agent UDS client sends auth header when configured."""

from unittest.mock import AsyncMock

import httpx
import pytest

from sidecar.app import config
from sidecar.app import host_agent_client as hac
from sidecar.app.host_agent_client import _agent_headers, probe_host_agent_health


def _http_status(code: int, path: str = "/v1/network/desired") -> httpx.HTTPStatusError:
    req = httpx.Request("GET", f"http://ai-swg-host-agent{path}")
    resp = httpx.Response(code, request=req)
    return httpx.HTTPStatusError(f"{code}", request=req, response=resp)


def test_agent_headers_empty_without_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SWG_HOST_AGENT_TOKEN", "")
    assert _agent_headers() == {}


def test_agent_headers_includes_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SWG_HOST_AGENT_TOKEN", "test-secret")
    assert _agent_headers() == {"X-SWG-Host-Agent-Token": "test-secret"}


@pytest.mark.asyncio
async def test_probe_host_agent_health_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SWG_HOST_AGENT_SOCKET", "/tmp/missing-host-agent.sock")
    monkeypatch.setattr(config, "SWG_HOST_AGENT_TOKEN", "")

    def _boom_transport():
        raise OSError("no socket")

    monkeypatch.setattr(hac, "_uds_transport", _boom_transport)
    st, ms, detail = await probe_host_agent_health(timeout=0.2)
    assert st == "unhealthy"
    assert ms >= 0.0
    assert detail


@pytest.mark.asyncio
async def test_fetch_network_desired_404_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hac, "_agent_request", AsyncMock(side_effect=_http_status(404)))
    assert await hac.fetch_network_desired() is None


@pytest.mark.asyncio
async def test_fetch_network_desired_405_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Older host-agent only had POST /v1/network/desired — GET was 405 and became a 500."""
    monkeypatch.setattr(hac, "_agent_request", AsyncMock(side_effect=_http_status(405)))
    assert await hac.fetch_network_desired() is None


@pytest.mark.asyncio
async def test_fetch_network_desired_500_still_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hac, "_agent_request", AsyncMock(side_effect=_http_status(500)))
    with pytest.raises(httpx.HTTPStatusError) as exc:
        await hac.fetch_network_desired()
    assert exc.value.response.status_code == 500


@pytest.mark.asyncio
async def test_fetch_network_desired_returns_document(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "schema_version": 2,
        "plane_isolation": "linked",
        "management": {
            "interface": "enp1s0",
            "dhcp4": False,
            "ipv4": {"address": "10.0.1.50", "prefix_length": 24, "gateway": "10.0.1.1"},
        },
        "data": {
            "interface": "enp2s0",
            "enabled": True,
            "dhcp4": False,
            "ipv4": {"address": "10.10.0.2", "prefix_length": 24},
        },
    }
    monkeypatch.setattr(hac, "_agent_request", AsyncMock(return_value=payload))
    doc = await hac.fetch_network_desired()
    assert doc is not None
    assert doc.plane_isolation == "linked"
    assert str(doc.data.ipv4.address) == "10.10.0.2"


@pytest.mark.asyncio
async def test_no_host_agent_reports_configured_and_not_configured_health(monkeypatch) -> None:
    from sidecar.app import config as config_mod
    from sidecar.app import host_agent_client as hac

    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_PRESENT", False)
    st = await hac.fetch_network_status()
    assert st.state == "CONFIGURED" and st.setup_required is False
    status, _ms, detail = await hac.probe_host_agent_health()
    assert status == "not_configured"
    assert "Setup" in detail


def test_agent_token_read_from_file_each_call(monkeypatch, tmp_path) -> None:
    from sidecar.app import config as config_mod
    from sidecar.app import host_agent_client as hac

    tok = tmp_path / "token"
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN", "env-token")
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN_FILE", str(tok))
    # File set but missing (agent not started): no header rather than the env token.
    assert hac._agent_headers() == {}
    tok.write_text("a" * 64 + "\n")
    assert hac._agent_headers() == {"X-SWG-Host-Agent-Token": "a" * 64}
    tok.write_text("b" * 64 + "\n")  # agent restarted with a new token
    assert hac._agent_headers() == {"X-SWG-Host-Agent-Token": "b" * 64}
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN_FILE", "")
    assert hac._agent_headers() == {"X-SWG-Host-Agent-Token": "env-token"}
