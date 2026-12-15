"""W4-B r8 / review P3: every backup route refuses authenticated non-superadmins.

Product gates remain ``Depends(require_role("superadmin"))`` on create, list, download,
verify, upload, and restore. These tests prove each route returns 403 for admin,
auditor, and policy_editor (the non-superadmin Admin API roles that exist; there is
no separate ``read-only`` / ``readonly`` role name in ``rbac.py``), and that a refusal
writes no backup file, changes no Redis keys, and writes no audit ``completed`` row.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import backup_api as backup_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.async_runtime import write_gzip_json_backup
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_backup_upload_integrity_w4b import EMPTY_POLICIES, _meta_coll, _valid_backup_payload
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_restore_atomic import LIVE, RestoreRedis

# Non-superadmin roles that exist in the Admin API matrix (rbac.py).
# ``auditor`` is the read-oriented role; there is no distinct ``read-only`` role id.
_NON_SUPERADMIN_ROLES = ("admin", "auditor", "policy_editor")

_SEED_NAME = "swg-backup-20261210T120000Z-rbacseed.json.gz"


class _RbacRedis(RestoreRedis):
    """RestoreRedis plus the lifespan helpers TestClient shutdown expects."""

    async def eval(self, *_a: Any, **_k: Any) -> int:
        return 1

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


def _redis_snapshot(redis_client: Any) -> Any:
    if isinstance(redis_client, RestoreRedis):
        return redis_client.live()
    if isinstance(redis_client, _FakeRedis):
        return dict(redis_client.kv)
    raise TypeError(f"unsupported redis stub: {type(redis_client)!r}")


def _audit_completed_rows(trail: _FakeAuditColl) -> list[dict]:
    return [
        row
        for row in trail.rows
        if (row.get("details") or {}).get("state") == "completed"
    ]


def _wire(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    redis: Any | None = None,
) -> tuple[Any, _FakeAuditColl, MagicMock]:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    rds = redis if redis is not None else _RbacRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    trail = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    meta = _meta_coll()
    monkeypatch.setattr(database_mod, "backups_meta_collection", meta)
    monkeypatch.setattr(
        backup_mod,
        "_collect_redis_policies",
        AsyncMock(return_value=dict(EMPTY_POLICIES)),
    )
    monkeypatch.setattr(backup_mod, "BACKUP_UPLOAD_MAX_COMPRESSED_BYTES", 64 * 1024)
    monkeypatch.setattr(backup_mod, "BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES", 256 * 1024)
    monkeypatch.setattr(backup_mod, "BACKUP_UPLOAD_MAX_ENTRIES", 50)
    return rds, trail, meta


def _seed_backup_file(tmp_path: Path) -> Path:
    payload = _valid_backup_payload()
    path = tmp_path / _SEED_NAME
    write_gzip_json_backup(path, payload)
    return path


def _assert_refused(
    *,
    response,
    tmp_path: Path,
    redis: Any,
    redis_before: Any,
    trail: _FakeAuditColl,
    seed_mtime: float | None = None,
    seed_bytes: bytes | None = None,
) -> None:
    assert response.status_code == 403, response.text
    assert response.json().get("detail") == "Insufficient permissions"
    assert _redis_snapshot(redis) == redis_before
    assert _audit_completed_rows(trail) == []
    # No new backup artefacts; seed (if any) untouched.
    written = sorted(p.name for p in tmp_path.glob("*.json.gz"))
    tmp_artifacts = list(tmp_path.glob(".*tmp*"))
    assert tmp_artifacts == []
    if seed_bytes is None:
        assert written == []
    else:
        assert written == [_SEED_NAME]
        seed = tmp_path / _SEED_NAME
        assert seed.read_bytes() == seed_bytes
        if seed_mtime is not None:
            assert seed.stat().st_mtime == seed_mtime


@pytest.mark.parametrize("role", _NON_SUPERADMIN_ROLES)
def test_backup_create_non_superadmin_is_403(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    redis, trail, meta = _wire(monkeypatch, tmp_path)
    before = _redis_snapshot(redis)
    token = _mint_bearer(monkeypatch, tmp_path, roles=[role], tenant_id="global")
    with TestClient(app_main.app) as client:
        resp = client.post("/api/backup/create", headers={"Authorization": f"Bearer {token}"})
    _assert_refused(response=resp, tmp_path=tmp_path, redis=redis, redis_before=before, trail=trail)
    assert meta._docs == []


@pytest.mark.parametrize("role", _NON_SUPERADMIN_ROLES)
def test_backup_list_non_superadmin_is_403(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    redis, trail, meta = _wire(monkeypatch, tmp_path)
    before = _redis_snapshot(redis)
    token = _mint_bearer(monkeypatch, tmp_path, roles=[role], tenant_id="global")
    with TestClient(app_main.app) as client:
        resp = client.get("/api/backups", headers={"Authorization": f"Bearer {token}"})
    _assert_refused(response=resp, tmp_path=tmp_path, redis=redis, redis_before=before, trail=trail)
    assert meta._docs == []


@pytest.mark.parametrize("role", _NON_SUPERADMIN_ROLES)
def test_backup_download_non_superadmin_is_403(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    redis, trail, _meta = _wire(monkeypatch, tmp_path)
    seed = _seed_backup_file(tmp_path)
    seed_bytes = seed.read_bytes()
    seed_mtime = seed.stat().st_mtime
    before = _redis_snapshot(redis)
    token = _mint_bearer(monkeypatch, tmp_path, roles=[role], tenant_id="global")
    with TestClient(app_main.app) as client:
        resp = client.get(
            f"/api/backup/download/{_SEED_NAME}",
            headers={"Authorization": f"Bearer {token}"},
        )
    _assert_refused(
        response=resp,
        tmp_path=tmp_path,
        redis=redis,
        redis_before=before,
        trail=trail,
        seed_mtime=seed_mtime,
        seed_bytes=seed_bytes,
    )


@pytest.mark.parametrize("role", _NON_SUPERADMIN_ROLES)
def test_backup_verify_non_superadmin_is_403(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    redis, trail, _meta = _wire(monkeypatch, tmp_path)
    seed = _seed_backup_file(tmp_path)
    seed_bytes = seed.read_bytes()
    seed_mtime = seed.stat().st_mtime
    before = _redis_snapshot(redis)
    token = _mint_bearer(monkeypatch, tmp_path, roles=[role], tenant_id="global")
    with TestClient(app_main.app) as client:
        resp = client.post(
            "/api/backup/verify",
            headers={"Authorization": f"Bearer {token}"},
            json={"filename": _SEED_NAME},
        )
    _assert_refused(
        response=resp,
        tmp_path=tmp_path,
        redis=redis,
        redis_before=before,
        trail=trail,
        seed_mtime=seed_mtime,
        seed_bytes=seed_bytes,
    )


@pytest.mark.parametrize("role", _NON_SUPERADMIN_ROLES)
def test_backup_upload_non_superadmin_is_403(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    redis, trail, meta = _wire(monkeypatch, tmp_path)
    before = _redis_snapshot(redis)
    token = _mint_bearer(monkeypatch, tmp_path, roles=[role], tenant_id="global")
    body = gzip.compress(json.dumps(_valid_backup_payload(), default=str).encode("utf-8"), compresslevel=6)
    name = "swg-backup-20261210T120000Z-upload.json.gz"
    with TestClient(app_main.app) as client:
        resp = client.post(
            "/api/backup/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": (name, body, "application/gzip")},
        )
    _assert_refused(response=resp, tmp_path=tmp_path, redis=redis, redis_before=before, trail=trail)
    assert meta._docs == []


@pytest.mark.parametrize("role", _NON_SUPERADMIN_ROLES)
def test_backup_restore_non_superadmin_is_403(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    redis, trail, _meta = _wire(monkeypatch, tmp_path)
    # Seed a valid restore candidate and live Redis so a leaked call would mutate both.
    seed = _seed_backup_file(tmp_path)
    seed_bytes = seed.read_bytes()
    seed_mtime = seed.stat().st_mtime
    assert redis.data[next(iter(LIVE))]  # live policy keys present
    before = _redis_snapshot(redis)
    token = _mint_bearer(monkeypatch, tmp_path, roles=[role], tenant_id="global")
    with TestClient(app_main.app) as client:
        resp = client.post(
            "/api/backup/restore",
            headers={"Authorization": f"Bearer {token}"},
            json={"filename": _SEED_NAME, "confirm": True},
        )
    _assert_refused(
        response=resp,
        tmp_path=tmp_path,
        redis=redis,
        redis_before=before,
        trail=trail,
        seed_mtime=seed_mtime,
        seed_bytes=seed_bytes,
    )
