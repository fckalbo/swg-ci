"""W5-ACCESS-P1 Slice B — A2 domain ACL refuse + deny sentinel + hard-fail apply."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.access import compile as compile_mod
from sidecar.app.auth import Identity
from sidecar.app.ztna import config_render
from sidecar.app.ztna import store as ztna_store
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan
from sidecar.tests.test_ztna_m2 import _FakeZtnaColl

DENY = config_render.DENY_SENTINEL_USER


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


def _mint_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secrets = tmp_path / "secrets"
    secrets.mkdir(exist_ok=True)
    (secrets / "shared_secret").write_text("fixture-shared-secret-value-32bytes==\n", encoding="utf-8")
    (secrets / "cookie_secret").write_text("fixture-cookie-secret-value-32bytes==\n", encoding="utf-8")
    (secrets / "oidc_client_secret").write_text("fixture-oidc-client-secret-value-xx\n", encoding="utf-8")
    monkeypatch.setattr(config, "POMERIUM_SECRETS_DIR", str(secrets))
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET_FILE", "")
    monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(tmp_path / "config.yaml"))
    monkeypatch.setattr(config, "POMERIUM_CONFIG_TEMPLATE", "")
    monkeypatch.setattr(config, "SWG_MGMT_IP", "10.213.0.10")
    monkeypatch.setattr(config, "SWG_DATA_IP", "10.213.0.11")
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", True)


def test_render_no_domain_fallback_empty_catalog() -> None:
    text = config_render._routes_yaml([], data_ip="10.213.0.11")
    assert "ai-swg.local" not in text
    assert "allowed_domains" not in text
    assert DENY in text


def test_render_no_domain_fallback_empty_acl() -> None:
    text = config_render._routes_yaml(
        [
            {
                "from_url": "https://10.213.0.11:8445",
                "to_url": "http://ztna-demo-app:80",
                "allowed_domains": [],
                "allowed_users": [],
                "enabled": True,
            }
        ],
        data_ip="10.213.0.11",
    )
    assert "allowed_domains" not in text
    assert "ai-swg.local" not in text
    assert DENY in text


def test_render_no_domain_fallback_orphan_routes() -> None:
    text = config_render._routes_yaml(
        [{"from_url": "", "to_url": "", "enabled": True}],
        data_ip="10.213.0.11",
    )
    assert "allowed_domains" not in text
    assert "ai-swg.local" not in text
    assert DENY in text


def test_render_empty_users_explicit_deny_sentinel() -> None:
    text = config_render._routes_yaml(
        [
            {
                "from_url": "https://app.lab:8445",
                "to_url": "http://upstream:80",
                "allowed_users": [],
                "enabled": True,
            }
        ],
        data_ip="10.213.0.11",
    )
    assert f'- "{DENY}"' in text or f"- {DENY!r}" in text or DENY in text
    assert "allowed_domains" not in text


@pytest.mark.asyncio
async def test_compile_clears_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    async def _upsert(**kwargs):
        captured.update(kwargs)
        return kwargs

    monkeypatch.setattr(ztna_store, "list_apps", AsyncMock(return_value=[
        {
            "app_id": "timesheets",
            "name": "Timesheets",
            "from_url": "https://x",
            "to_url": "http://y",
            "allowed_domains": ["ai-swg.local"],
            "allowed_users": ["a@b.c"],
            "enabled": True,
        }
    ]))
    monkeypatch.setattr(ztna_store, "upsert_app", _upsert)
    await compile_mod._apply_ztna_user_cache("global", {"timesheets": {"a@b.c"}})
    assert captured.get("allowed_domains") == []


def test_ztna_upsert_rejects_allowed_domains(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path
) -> None:
    coll = _FakeZtnaColl()
    _mint_secrets(monkeypatch, tmp_path)
    monkeypatch.setattr(database, "ztna_apps_collection", coll)
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.post(
                "/api/v1/ztna/apps",
                json={
                    "app_id": "timesheets",
                    "from_url": "https://10.213.0.11:8445",
                    "to_url": "http://ztna-demo-app:80",
                    "allowed_domains": ["ai-swg.local"],
                },
            )
            assert r.status_code == 422, r.text
            assert "domain_acl" in r.text.lower() or "domain_acl_forbidden" in r.text
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_upsert_hard_fails_when_compile_fails(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path
) -> None:
    coll = _FakeZtnaColl()
    _mint_secrets(monkeypatch, tmp_path)
    monkeypatch.setattr(database, "ztna_apps_collection", coll)
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )

    async def _boom(*_a, **_k):
        raise RuntimeError("inject_compile_fail")

    monkeypatch.setattr("sidecar.app.access.compile.compile_tenant", _boom)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.post(
                "/api/v1/ztna/apps",
                json={
                    "app_id": "timesheets",
                    "from_url": "https://10.213.0.11:8445",
                    "to_url": "http://ztna-demo-app:80",
                    "allowed_domains": [],
                },
            )
            assert r.status_code >= 500, r.text
            body = r.json()
            assert body.get("ok") is not True
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


@pytest.mark.asyncio
async def test_delete_hard_fails_when_compile_fails(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path
) -> None:
    coll = _FakeZtnaColl()
    _mint_secrets(monkeypatch, tmp_path)
    monkeypatch.setattr(database, "ztna_apps_collection", coll)
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    await ztna_store.upsert_app(
        app_id="timesheets",
        name="t",
        from_url="https://10.213.0.11:8445",
        to_url="http://ztna-demo-app:80",
        allowed_domains=[],
    )

    async def _boom(*_a, **_k):
        raise RuntimeError("inject_compile_fail")

    monkeypatch.setattr("sidecar.app.access.compile.compile_tenant", _boom)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.delete("/api/v1/ztna/apps/timesheets")
            assert r.status_code >= 500, r.text
            assert r.json().get("ok") is not True
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_seed_demo_hard_fails_when_grant_path_fails(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path
) -> None:
    coll = _FakeZtnaColl()
    _mint_secrets(monkeypatch, tmp_path)
    monkeypatch.setattr(database, "ztna_apps_collection", coll)
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )

    async def _boom(*_a, **_k):
        raise RuntimeError("inject_seed_fail")

    monkeypatch.setattr("sidecar.app.access.store.upsert_local_group", _boom)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/api/v1/ztna/apps/seed-demo")
            assert r.status_code >= 500, r.text
            assert r.json().get("ok") is not True
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


@pytest.mark.asyncio
async def test_grant_rejects_app_with_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.access import routes as access_routes

    monkeypatch.setattr(
        ztna_store,
        "get_app",
        AsyncMock(return_value={"app_id": "timesheets", "allowed_domains": ["ai-swg.local"]}),
    )
    # Call the validation helper directly once exported
    with pytest.raises(ValueError, match="clear_domain_acl_first|domain"):
        await access_routes._refuse_grant_if_domain_acl(
            "global", {"kind": "private_app", "id": "timesheets"}
        )
