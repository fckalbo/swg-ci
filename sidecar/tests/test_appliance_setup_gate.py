"""SETUP_REQUIRED gate on classify and DLP paths."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.appliance_setup import enforce_appliance_configured, invalidate_setup_cache
from sidecar.app.models.network_host import NetworkStatusResponse
from sidecar.tests.conftest import FakeRedis, mint_classify_token, patch_local_policy_lifespan


def _patch_lifespan(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "ensure_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.1))
    monkeypatch.setattr(classifier, "slow_path_milvus_only", AsyncMock(return_value=0.0))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", AsyncMock(return_value=(0.0, 0.0)))
    monkeypatch.setattr(classifier, "fetch_page_text", AsyncMock(return_value=""))
    monkeypatch.setattr(classifier, "milvus_insert_async", AsyncMock())
    monkeypatch.setattr(classifier, "milvus_search_async", AsyncMock(return_value=0.0))


async def _identity(_request: Request):
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


@pytest.fixture(autouse=True)
def _clear_override():
    invalidate_setup_cache()
    yield
    invalidate_setup_cache()
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


@pytest.mark.asyncio
async def test_enforce_raises_when_setup_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    mock_status = NetworkStatusResponse(
        state="BOOTSTRAP",
        setup_required=True,
        agent_reachable=True,
    )
    with patch(
        "sidecar.app.appliance_setup.fetch_network_status",
        new=AsyncMock(return_value=mock_status),
    ):
        with pytest.raises(HTTPException) as exc:
            await enforce_appliance_configured()
    assert exc.value.status_code == 403
    assert exc.value.headers.get("X-Appliance-State") == "SETUP_REQUIRED"


def test_classify_blocked_when_setup_required(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    mock_status = NetworkStatusResponse(
        state="BOOTSTRAP",
        setup_required=True,
        agent_reachable=True,
    )
    tok = mint_classify_token()
    with patch(
        "sidecar.app.appliance_setup.fetch_network_status",
        new=AsyncMock(return_value=mock_status),
    ):
        with TestClient(app_main.app) as client:
            r = client.post(
                "/classify",
                json={"url": "https://example.com", "method": "GET", "channel": "web"},
                headers={"Authorization": f"Bearer {tok}"},
            )
    assert r.status_code == 403
    assert r.headers.get("X-Appliance-State") == "SETUP_REQUIRED"


def test_classify_canary_allowed_during_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    mock_status = NetworkStatusResponse(state="BOOTSTRAP", setup_required=True, agent_reachable=True)
    tok = mint_classify_token()
    with patch(
        "sidecar.app.appliance_setup.fetch_network_status",
        new=AsyncMock(return_value=mock_status),
    ):
        with TestClient(app_main.app) as client:
            r = client.get(
                "/classify/test-canary",
                headers={"Authorization": f"Bearer {tok}"},
            )
    assert r.status_code == 200


def test_classify_allowed_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    mock_status = NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=True)
    tok = mint_classify_token()
    with patch(
        "sidecar.app.appliance_setup.fetch_network_status",
        new=AsyncMock(return_value=mock_status),
    ):
        with TestClient(app_main.app) as client:
            r = client.post(
                "/classify",
                json={"url": "https://example.com", "method": "GET", "channel": "web"},
                headers={"Authorization": f"Bearer {tok}"},
            )
    assert r.status_code != 403 or r.headers.get("X-Appliance-State") != "SETUP_REQUIRED"


@pytest.mark.asyncio
async def test_appliance_without_host_agent_does_not_gate_traffic(monkeypatch: pytest.MonkeyPatch) -> None:
    """rc13: the image ships no host agent; the strict gate read the unreachable agent
    as "setup required" and refused every website (Envoy showed 503). On the image
    Setup owns the network and starts the stack only after applying it."""
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE_STRICT", True)
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_PRESENT", False)
    await enforce_appliance_configured()  # must not raise


@pytest.mark.asyncio
async def test_unreachable_host_agent_still_gates_when_present(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hosts that do run the agent keep the strict behaviour."""
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE_STRICT", True)
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_PRESENT", True)
    down = NetworkStatusResponse(state="FACTORY", setup_required=True, agent_reachable=False)
    with patch("sidecar.app.appliance_setup.fetch_network_status", new=AsyncMock(return_value=down)):
        with pytest.raises(HTTPException) as exc:
            await enforce_appliance_configured()
    assert exc.value.status_code == 403
