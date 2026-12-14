"""JWT audience separation (B7): admin tokens must not work on classify and vice versa."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import FakeRedis, RSA_PUBLIC_KEY_PATH, mint_classify_token, mint_rs256_token
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_classify_branches import _mock_policy_batch
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_admin_token_rejected_on_classify(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Admin-audience JWT must not authenticate POST /classify."""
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

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()

    admin_tok = mint_rs256_token(roles=[], tenant_id="global", sub="u1")
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://example.com/", "jwt_token": admin_tok})
    assert r.status_code == 401


def test_classify_token_rejected_on_admin_route(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Classify-audience JWT must not authenticate admin API routes."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    classify_tok = mint_classify_token(roles=["admin"], tenant_id="global", sub="u1")
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()

    with TestClient(app_main.app) as client:
        r = client.get("/admin/blocklist", headers={"Authorization": f"Bearer {classify_tok}"})
    assert r.status_code == 401


def test_classify_token_accepted_on_classify(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Classify-audience JWT works on POST /classify when policy allows."""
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
    _mock_policy_batch(monkeypatch, whitelisted=True)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()

    tok = mint_classify_token(tenant_id="global", sub="u1", roles=[])
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://example.com/", "jwt_token": tok})
    assert r.status_code == 200
    assert r.json()["verdict"] == "allow"


def test_admin_bearer_accepted_on_admin_route(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Admin-audience JWT works on admin routes."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/blocklist", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
