"""Per-tenant fail-open configuration (H4-13)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import get_tenant_key
from sidecar.app.policy.tenant_config import get_tenant_fail_open, set_tenant_fail_open
from sidecar.tests.conftest import FakeRedis, patch_empty_policy_batch


async def _tenant_identity(request: Request) -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="tenant-a", user_id="tester", claims={})


def _patch_classify_lifespan(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.tests.conftest import patch_local_policy_lifespan

    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))


@pytest.mark.asyncio
async def test_get_tenant_fail_open_reads_redis_override(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRedis()
    fake.hashes[get_tenant_key("swg:tenant_config", tenant_id="tenant-a")] = {"fail_open": "false"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", True)
    assert await get_tenant_fail_open("tenant-a") is False


@pytest.mark.asyncio
async def test_set_tenant_fail_open_persists() -> None:
    fake = FakeRedis()
    database_mod.redis_client = fake
    await set_tenant_fail_open("tenant-a", False)
    stored = fake.hashes[get_tenant_key("swg:tenant_config", tenant_id="tenant-a")]["fail_open"]
    assert stored == "false"


def test_triton_timeout_uses_tenant_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tenant fail_open=false blocks on Triton timeout even when global FAIL_OPEN=true."""
    async def mock_call_triton(*_a, **_k):
        raise classifier.TritonTimeoutError()

    _patch_classify_lifespan(monkeypatch)
    patch_empty_policy_batch(monkeypatch)
    fake = FakeRedis()
    fake.hashes[get_tenant_key("swg:tenant_config", tenant_id="tenant-a")] = {"fail_open": "false"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", True)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", mock_call_triton)

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _tenant_identity
    try:
        with TestClient(app_main.app) as client:
            response = client.post(
                "/classify",
                json={"url": "https://example.com/path", "method": "GET"},
            )
        payload = response.json()
        assert payload["verdict"] == "block"
        assert payload.get("fail_closed") is True
        assert payload["reason"] == "triton_timeout"
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
