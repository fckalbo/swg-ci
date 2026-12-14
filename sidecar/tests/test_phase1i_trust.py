"""Phase 1-I trust, concurrency, and rate-limit hardening tests."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.classifier_routes import _enforce_classify_rate_limit
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.tests.conftest import FakeRedis, patch_local_policy_lifespan
from sidecar.tests.test_admin_routes_coverage import _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _patch_classify_lifespan(monkeypatch: pytest.MonkeyPatch) -> None:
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


async def _identity_tenant_a(_request) -> Identity:
    return Identity(tenant_id="tenant-a", user_id="u1", claims={}, roles=["admin"])


def test_tenant_config_cross_tenant_get_returns_403(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Non-superadmin cannot read another tenant's fail-open config."""
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id="tenant-a", sub="admin-a")

    with TestClient(app_main.app) as client:
        ok = client.get(
            "/admin/tenants/tenant-a/config",
            headers={"Authorization": f"Bearer {tok}"},
        )
        bad = client.get(
            "/admin/tenants/tenant-b/config",
            headers={"Authorization": f"Bearer {tok}"},
        )

    assert ok.status_code == 200
    assert bad.status_code == 403
    assert bad.json()["detail"] == "Access denied for this tenant"


def test_tenant_config_superadmin_cross_tenant_ok(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Superadmin may read any tenant config."""
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="tenant-a", sub="root")

    with TestClient(app_main.app) as client:
        resp = client.get(
            "/admin/tenants/tenant-b/config",
            headers={"Authorization": f"Bearer {tok}"},
        )

    assert resp.status_code == 200
    assert resp.json()["tenant_id"] == "tenant-b"


def test_require_tenant_scope_unit() -> None:
    """Helper rejects mismatched tenant unless superadmin."""
    principal = Identity(tenant_id="tenant-a", user_id="u", claims={}, roles=["admin"])
    with pytest.raises(HTTPException) as exc:
        admin_mod._require_tenant_scope(principal, "tenant-b")
    assert exc.value.status_code == 403

    superadmin = Identity(tenant_id="tenant-a", user_id="u", claims={}, roles=["superadmin"])
    assert admin_mod._require_tenant_scope(superadmin, "tenant-b") == "tenant-b"


@pytest.mark.asyncio
async def test_classify_rate_limit_redis_error_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Redis errors during classify rate limit return 503 (fail-closed)."""
    broken = MagicMock()
    broken.incr = AsyncMock(side_effect=RuntimeError("redis down"))
    monkeypatch.setattr(database_mod, "redis_client", broken)
    monkeypatch.setattr(config_mod, "CLASSIFY_RATE_LIMIT_RPS", 5)

    with pytest.raises(HTTPException) as exc:
        await _enforce_classify_rate_limit(tenant_id="global", user_id="alice")
    assert exc.value.status_code == 503
    assert "rate limiting" in exc.value.detail.lower()


def test_health_dependency_error_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    """/health must not echo internal exception text."""
    _patch_lifespan_deps(monkeypatch)
    broken = FakeRedis()
    broken.ping = AsyncMock(side_effect=ConnectionError("secret-host:6379 refused"))
    monkeypatch.setattr(database_mod, "redis_client", broken)

    with TestClient(app_main.app) as client:
        resp = client.get("/health")

    assert resp.status_code == 503
    assert resp.json()["detail"] == "dependency_unavailable"
    assert "secret-host" not in resp.text


def test_dev_fallback_blocked_when_environment_production(monkeypatch: pytest.MonkeyPatch) -> None:
    """Classify dev tenant fallback is disabled when ENVIRONMENT=production."""
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    assert auth_mod._dev_fallback_allowed() is False


@pytest.mark.asyncio
async def test_snapshot_build_skipped_when_distributed_lock_held(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Second worker skips rebuild when Redis build lock is already held."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)

    lock_redis = FakeRedis()
    lock_key = "swg:edge_snapshot:build:global"
    lock_redis.kv[lock_key] = "other-worker"
    monkeypatch.setattr(database_mod, "redis_client", lock_redis)

    result = await sb.build_edge_policy_snapshot("global")
    assert result.get("skipped") is True
    assert result.get("reason") == "snapshot_build_lock_held"
    assert not (tmp_path / "current.json").exists()


@pytest.mark.asyncio
async def test_admin_write_rate_limit_redis_error_returns_503(monkeypatch: pytest.MonkeyPatch) -> None:
    """Admin write rate limit fails closed when Redis errors."""
    from sidecar.app import admin_rate_limit as rl_mod

    broken = MagicMock()
    broken.incr = AsyncMock(side_effect=RuntimeError("redis down"))
    monkeypatch.setattr(database_mod, "redis_client", broken)
    principal = Identity(tenant_id="global", user_id="editor", claims={}, roles=["policy_editor"])

    with pytest.raises(HTTPException) as exc:
        await rl_mod.enforce_admin_write_limit(principal)
    assert exc.value.status_code == 503
