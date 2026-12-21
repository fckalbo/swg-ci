"""backup_api helpers and routes; user_prefs merge + routes; admin_scripts registry + mock run."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import bcrypt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import backup_api as backup_mod
from sidecar.app import user_prefs as prefs_mod
from sidecar.app.auth import get_tenant_key
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_restore_atomic import RestoreRedis


def test_safe_backup_basename() -> None:
    """Verify safe backup basename."""
    assert backup_mod._safe_backup_basename("swg-backup-20240101T000000Z-user.json.gz") == "swg-backup-20240101T000000Z-user.json.gz"
    with pytest.raises(HTTPException):
        backup_mod._safe_backup_basename("../evil.json.gz")
    with pytest.raises(HTTPException):
        backup_mod._safe_backup_basename("not-a-backup.gz")


def test_config_public_snapshot_contains_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify config public snapshot contains flags."""
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    snap = backup_mod._config_public_snapshot()
    assert snap.get("DEV_MODE") is True


# Restore checks the caller may restore this tenant's backup (cross-tenant restore refused).
_SUPERADMIN = auth_mod.Identity(tenant_id="global", user_id="sa", claims={}, roles=["superadmin"])


@pytest.mark.asyncio
async def test_collect_and_restore_redis_policies(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify collect and restore redis policies."""
    r = RestoreRedis()
    r.data.clear()
    r.data[get_tenant_key("swg:whitelist", tenant_id="global")] = {"a.com"}
    r.data[get_tenant_key("swg:blocklist", tenant_id="global")] = {"b.com"}
    r.data[get_tenant_key("swg:overrides", tenant_id="global")] = {"b.com": "block"}
    r.data[get_tenant_key("swg:active_wildcards", tenant_id="global")] = {"*.x"}
    r.data[get_tenant_key("swg:active_wildcard_bases", tenant_id="global")] = {"x"}
    r.data[get_tenant_key("swg:wildcard_meta", tenant_id="global")] = {"wm": "{}"}
    monkeypatch.setattr(database_mod, "redis_client", r)
    blob = await backup_mod._collect_redis_policies("global")
    assert blob["whitelist"] == ["a.com"] and blob["blocklist"] == ["b.com"]
    tid, counts = await backup_mod._restore_redis_policies(blob, principal=_SUPERADMIN)
    assert tid == "global"
    assert counts["whitelist"] == 1


@pytest.mark.asyncio
async def test_restore_redis_policies_empty_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify restore redis policies empty lists."""
    r = RestoreRedis()
    r.data.clear()
    wl = get_tenant_key("swg:whitelist", tenant_id="global")
    r.data[wl] = {"leftover.example"}
    monkeypatch.setattr(database_mod, "redis_client", r)
    tid, counts = await backup_mod._restore_redis_policies({"tenant_id": "global"}, principal=_SUPERADMIN)
    assert tid == "global"
    assert counts["whitelist"] == 0
    assert wl not in r.data or len(r.data.get(wl) or ()) == 0


def test_merge_prefs_defaults_and_merge() -> None:
    """Verify merge prefs defaults and merge."""
    assert prefs_mod._merge_prefs(None)["theme"] == "light"
    merged = prefs_mod._merge_prefs(
        {"theme": "dark", "dashboard_refresh_sec": 30, "metric_cards": {"total_requests": False}}
    )
    assert merged["theme"] == "dark"
    # W8C-2: metric_cards is dead; stripped on read whatever is stored.
    assert "metric_cards" not in merged


def test_merge_prefs_invalid_ignored() -> None:
    """Verify merge prefs invalid ignored."""
    out = prefs_mod._merge_prefs({"theme": "neon", "dashboard_refresh_sec": 999})
    assert out["theme"] == "light"


def test_merge_prefs_system_maps_to_light() -> None:
    """Legacy system theme preference maps to light."""
    out = prefs_mod._merge_prefs({"theme": "system"})
    assert out["theme"] == "light"


def test_backup_list_and_create_and_restore_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify backup list and create and restore errors."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(
        backup_mod,
        "_collect_redis_policies",
        AsyncMock(
            return_value={
                "tenant_id": "global",
                "whitelist": [],
                "blocklist": [],
                "overrides": {},
                "active_wildcards": [],
                "active_wildcard_bases": [],
                "wildcard_meta": {},
            }
        ),
    )

    class FakeCursor:
        def sort(self, *_a, **_k):
            return self

        def limit(self, _n):
            return self

        def __aiter__(self):
            async def _g():
                if False:
                    yield {}

            return _g()

    meta_ins = AsyncMock()
    backups = MagicMock()
    backups.insert_one = meta_ins
    backups.find = MagicMock(return_value=FakeCursor())
    monkeypatch.setattr(database_mod, "backups_meta_collection", backups)
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())

    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        c1 = client.post("/api/backup/create", headers={"Authorization": f"Bearer {token}"})
    assert c1.status_code == 200
    name = c1.json()["filename"]

    with TestClient(app_main.app) as client:
        lst = client.get("/api/backups", headers={"Authorization": f"Bearer {token}"})
    assert lst.status_code == 200

    with TestClient(app_main.app) as client:
        bad = client.post(
            "/api/backup/restore",
            json={"filename": name, "confirm": False},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert bad.status_code == 400

    with TestClient(app_main.app) as client:
        nf = client.post(
            "/api/backup/restore",
            json={"filename": "swg-backup-20240101T000000Z-x.json.gz", "confirm": True},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert nf.status_code == 404

    raw = {"version": 1, "redis_policies": {"tenant_id": "global"}}
    badpath = tmp_path / "swg-backup-badver.json.gz"
    badpath.write_bytes(gzip.compress(json.dumps({"version": 2, "redis_policies": {}}).encode()))
    with TestClient(app_main.app) as client:
        rv = client.post(
            "/api/backup/restore",
            json={"filename": badpath.name, "confirm": True},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert rv.status_code == 400


def test_user_prefs_get_put(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify user prefs get put."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value=None)
    coll.update_one = AsyncMock()
    monkeypatch.setattr(database_mod, "user_preferences_collection", coll)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        g = client.get("/api/user/preferences", headers={"Authorization": f"Bearer {token}"})
    assert g.status_code == 200
    with TestClient(app_main.app) as client:
        p = client.put(
            "/api/user/preferences",
            headers={"Authorization": f"Bearer {token}"},
            json={"theme": "light", "dashboard_refresh_sec": 15},
        )
    assert p.status_code == 200


def test_user_prefs_put_bad_theme(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify user prefs put bad theme."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value=None)
    monkeypatch.setattr(database_mod, "user_preferences_collection", coll)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/api/user/preferences",
            headers={"Authorization": f"Bearer {token}"},
            json={"theme": "invalid"},
        )
    assert r.status_code == 400


def test_user_prefs_change_password(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify user prefs change password."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    ph = bcrypt.hashpw(b"oldpass12", bcrypt.gensalt()).decode()
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value={"username": "alice", "password_hash": ph})
    coll.update_one = AsyncMock()
    monkeypatch.setattr(database_mod, "admin_users_collection", coll)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], sub="alice")
    with TestClient(app_main.app) as client:
        r = client.put(
            "/api/user/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={"current_password": "oldpass12", "new_password": "newpass12345"},
        )
    assert r.status_code == 200


def test_admin_scripts_list_and_mock_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify admin scripts list and mock run."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(config_mod, "ADMIN_SCRIPTS_MOCK", True)
    monkeypatch.setattr(config_mod, "SCRIPTS_ROOT", "")
    # generate_jwt over HTTP is break-glass only (DEV_MODE + ALLOW_HTTP_GENERATE_JWT).
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "ALLOW_HTTP_GENERATE_JWT", True)
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value=None)
    coll.insert_one = AsyncMock()
    coll.update_one = AsyncMock()
    monkeypatch.setattr(database_mod, "script_executions_collection", coll)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        lst = client.get("/admin/scripts/registry", headers={"Authorization": f"Bearer {token}"})
    assert lst.status_code == 200
    with TestClient(app_main.app) as client:
        run = client.post(
            "/admin/scripts/generate_jwt/run",
            headers={"Authorization": f"Bearer {token}"},
            json={"args": ["--sub", "x"]},
        )
    assert run.status_code == 200


def test_admin_scripts_unknown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify admin scripts unknown."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/scripts/nope/run",
            headers={"Authorization": f"Bearer {token}"},
            json={},
        )
    assert r.status_code == 404


def test_generate_jwt_over_http_refused_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Without the break-glass flags, minting a JWT through the scripts API is refused."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(config_mod, "ADMIN_SCRIPTS_MOCK", True)
    monkeypatch.setattr(config_mod, "ALLOW_HTTP_GENERATE_JWT", False)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        run = client.post(
            "/admin/scripts/generate_jwt/run",
            headers={"Authorization": f"Bearer {token}"},
            json={"args": ["--sub", "x"]},
        )
    assert run.status_code == 403
