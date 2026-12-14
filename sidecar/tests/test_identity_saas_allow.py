"""L1 identity SaaS allow and /ready vs /health."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app.identity_saas_allow import clear_identity_saas_cache, host_is_identity_saas
from sidecar.app import config as config_mod
from sidecar.app import classifier
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.tests.test_logs_api import _FakeRedis, _patch_lifespan_deps
from sidecar.tests.test_policy_service import _base_kwargs


def test_identity_saas_hosts_from_seed() -> None:
    clear_identity_saas_cache()
    assert host_is_identity_saas("login.microsoft.com")
    assert host_is_identity_saas("login.microsoftonline.com")
    assert host_is_identity_saas("accounts.google.com")
    assert host_is_identity_saas("accounts.google.dz")
    assert host_is_identity_saas("accounts.google.co.uk")
    assert host_is_identity_saas("aws.amazon.com")
    assert host_is_identity_saas("login.microsoftonline.com")
    assert not host_is_identity_saas("evil.example")
    assert not host_is_identity_saas("google.tk")
    assert not host_is_identity_saas("")


def test_models_ready_soft_health(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", True)
    ok, detail = config_mod.models_ready_status()
    assert ok is False
    assert detail == "models_not_loaded"


def test_models_ready_ml_disabled(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)
    ok, detail = config_mod.models_ready_status()
    assert ok is False
    assert detail == "SWG_ML_DISABLED"


def test_models_ready_ok(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)
    ok, detail = config_mod.models_ready_status()
    assert ok is True
    assert detail == "ok"


def test_ready_503_health_200_when_models_missing(monkeypatch) -> None:
    """FB-A-009: /health stays process-live; /ready is 503 without weights."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    with TestClient(app_main.app) as client:
        health = client.get("/health")
        ready = client.get("/ready")
    assert health.status_code == 200
    assert ready.status_code == 503
    assert "SWG_ML_DISABLED" in ready.json().get("detail", "")


@pytest.mark.asyncio
async def test_policy_identity_saas_allow(monkeypatch) -> None:
    """Known identity SaaS hosts L1-allow before CONNECT / ML."""
    from sidecar.app.edge_policy import suffix_table
    from sidecar.app.policy.repository import PolicyRedisBatch

    async def _empty_batch(*_a, **_k):
        return PolicyRedisBatch()

    monkeypatch.setattr(PolicyRedisBatch, "load", _empty_batch)
    monkeypatch.setattr(suffix_table, "lookup_block", lambda _d: False)
    url = "https://login.microsoftonline.com/"
    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url=url))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["reason"] == "identity_saas_allow"
    assert decision.hit_type == "identity_saas_allow"


@pytest.mark.asyncio
async def test_policy_connect_google_dz_identity_saas(monkeypatch) -> None:
    """Regional Google accounts CONNECT must not brand-lookalike-block."""
    from sidecar.app.edge_policy import suffix_table
    from sidecar.app.policy.repository import PolicyRedisBatch

    async def _empty_batch(*_a, **_k):
        return PolicyRedisBatch()

    monkeypatch.setattr(PolicyRedisBatch, "load", _empty_batch)
    monkeypatch.setattr(suffix_table, "lookup_block", lambda _d: False)
    # CONNECT hosts are also checked against the live blocklist now (not listed here).
    from unittest.mock import AsyncMock

    from sidecar.app.policy import repository

    monkeypatch.setattr(repository, "is_blocklist_domain_live", AsyncMock(return_value=False))
    url = "https://accounts.google.dz/"
    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url=url, method="CONNECT"))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["reason"] == "identity_saas_allow"
    assert decision.hit_type == "identity_saas_allow"
