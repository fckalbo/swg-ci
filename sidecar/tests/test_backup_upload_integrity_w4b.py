"""W4-B: backup upload, integrity verify, and fail-closed restore gates.

Acceptance: superadmin-only upload; gzip-bomb / traversal refuse with nothing written;
verify-before-restore; non-integer generation still refused pre-MULTI (regression).
"""

from __future__ import annotations

import gzip
import json
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import backup_api as backup_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.async_runtime import write_gzip_json_backup
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_restore_atomic import (
    BACKUP_POLICIES,
    COUNTS,
    GEN,
    LIVE,
    RestoreRedis,
    SUPER,
    T,
    _request,
)

EMPTY_POLICIES = {
    "tenant_id": "global",
    "whitelist": [],
    "blocklist": [],
    "overrides": {},
    "active_wildcards": [],
    "active_wildcard_bases": [],
    "wildcard_meta": {},
}


def _gz_bytes(payload: dict[str, Any]) -> bytes:
    return gzip.compress(json.dumps(payload, default=str).encode("utf-8"), compresslevel=6)


def _gzip_bomb(*, compressed_cap: int, target_raw: int) -> bytes:
    """Small gzip whose inflated size exceeds ``target_raw`` (and the product cap)."""
    # Highly compressible zeros; keep compressed under typical upload caps.
    raw = b"\x00" * target_raw
    blob = gzip.compress(raw, compresslevel=9)
    assert len(blob) < compressed_cap
    assert len(gzip.decompress(blob)) >= target_raw
    return blob


def _meta_coll() -> MagicMock:
    class FakeCursor:
        def __init__(self, docs: list[dict]):
            self._docs = docs

        def sort(self, *_a, **_k):
            return self

        def limit(self, _n):
            return self

        def __aiter__(self):
            async def _g():
                for d in self._docs:
                    yield dict(d)

            return _g()

    docs: list[dict] = []
    coll = MagicMock()
    coll._docs = docs

    async def insert_one(doc: dict) -> None:
        docs.append(dict(doc))

    coll.insert_one = AsyncMock(side_effect=insert_one)
    coll.find = MagicMock(side_effect=lambda *_a, **_k: FakeCursor(docs))
    return coll


def _wire_backup_app(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> MagicMock:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    meta = _meta_coll()
    monkeypatch.setattr(database_mod, "backups_meta_collection", meta)
    monkeypatch.setattr(
        backup_mod,
        "_collect_redis_policies",
        AsyncMock(return_value=dict(EMPTY_POLICIES)),
    )
    # Tight caps so unit tests do not allocate huge buffers.
    monkeypatch.setattr(backup_mod, "BACKUP_UPLOAD_MAX_COMPRESSED_BYTES", 64 * 1024)
    monkeypatch.setattr(backup_mod, "BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES", 256 * 1024)
    monkeypatch.setattr(backup_mod, "BACKUP_UPLOAD_MAX_ENTRIES", 50)
    return meta


def _valid_backup_payload(*, corrupt_integrity: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "version": 1,
        "created_at": "2026-12-10T00:00:00+00:00",
        "created_by": "qa",
        "redis_policies": dict(EMPTY_POLICIES),
        "manifest": {"redis_policies": {k: 0 for k in COUNTS}},
        "config_snapshot": {"DEV_MODE": False},
        "admin_audit_export": [],
    }
    digest = backup_mod.compute_backup_integrity_sha256(payload)
    payload["integrity"] = {"alg": "sha256", "sha256": digest}
    if corrupt_integrity:
        payload["integrity"]["sha256"] = "0" * 64
    return payload


# --------------------------------------------------------------------------- upload


def test_upload_valid_backup_as_superadmin_is_listed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    meta = _wire_backup_app(monkeypatch, tmp_path)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    name = "swg-backup-20261210T120000Z-qa.json.gz"
    body = _gz_bytes(_valid_backup_payload())
    with TestClient(app_main.app) as client:
        up = client.post(
            "/api/backup/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": (name, body, "application/gzip")},
        )
    assert up.status_code == 200, up.text
    assert up.json()["filename"] == name
    assert (tmp_path / name).is_file()
    assert any(d.get("filename") == name for d in meta._docs)
    with TestClient(app_main.app) as client:
        lst = client.get("/api/backups", headers={"Authorization": f"Bearer {token}"})
    assert lst.status_code == 200
    assert any(b.get("filename") == name for b in lst.json()["backups"])


def test_upload_non_superadmin_is_403(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _wire_backup_app(monkeypatch, tmp_path)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id="global")
    name = "swg-backup-20261210T120000Z-qa.json.gz"
    body = _gz_bytes(_valid_backup_payload())
    with TestClient(app_main.app) as client:
        up = client.post(
            "/api/backup/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": (name, body, "application/gzip")},
        )
    assert up.status_code == 403
    assert list(tmp_path.glob("*.json.gz")) == []
    assert list(tmp_path.glob(".*tmp*")) == []


def test_upload_path_traversal_writes_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _wire_backup_app(monkeypatch, tmp_path)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    body = _gz_bytes(_valid_backup_payload())
    with TestClient(app_main.app) as client:
        up = client.post(
            "/api/backup/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": ("../evil-swg-backup-x.json.gz", body, "application/gzip")},
        )
    assert up.status_code == 400
    assert list(tmp_path.glob("*.json.gz")) == []
    assert list(tmp_path.glob(".*tmp*")) == []
    assert not (tmp_path.parent / "evil-swg-backup-x.json.gz").exists()


def test_upload_gzip_bomb_decompressed_cap_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _wire_backup_app(monkeypatch, tmp_path)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    # Cap is 256 KiB; inflate well past it.
    bomb = _gzip_bomb(compressed_cap=64 * 1024, target_raw=512 * 1024)
    name = "swg-backup-20261210T120000Z-bomb.json.gz"
    with TestClient(app_main.app) as client:
        up = client.post(
            "/api/backup/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": (name, bomb, "application/gzip")},
        )
    assert up.status_code in (400, 413), up.text
    assert list(tmp_path.glob("*.json.gz")) == []
    assert list(tmp_path.glob(".*tmp*")) == []


def test_upload_entry_count_cap_writes_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _wire_backup_app(monkeypatch, tmp_path)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    policies = {
        **EMPTY_POLICIES,
        "whitelist": [f"host-{i}.example" for i in range(60)],
    }
    payload = {
        "version": 1,
        "redis_policies": policies,
        "manifest": {"redis_policies": {**{k: 0 for k in COUNTS}, "whitelist": 60}},
        "config_snapshot": {},
        "admin_audit_export": [],
    }
    payload["integrity"] = {
        "alg": "sha256",
        "sha256": backup_mod.compute_backup_integrity_sha256(payload),
    }
    name = "swg-backup-20261210T120000Z-many.json.gz"
    with TestClient(app_main.app) as client:
        up = client.post(
            "/api/backup/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": (name, _gz_bytes(payload), "application/gzip")},
        )
    assert up.status_code in (400, 413), up.text
    assert list(tmp_path.glob("*.json.gz")) == []
    assert list(tmp_path.glob(".*tmp*")) == []


# --------------------------------------------------------------------------- verify + restore


@pytest.mark.asyncio
async def test_verify_ok_then_restore_still_uses_staging_watch_incrable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    r = RestoreRedis()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    trail = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())

    payload = {
        "version": 1,
        "redis_policies": dict(BACKUP_POLICIES),
        "manifest": {"redis_policies": COUNTS},
        "config_snapshot": {},
        "admin_audit_export": [],
    }
    payload["integrity"] = {
        "alg": "sha256",
        "sha256": backup_mod.compute_backup_integrity_sha256(payload),
    }
    name = "swg-backup-20261210T081000Z-qaproof.json.gz"
    write_gzip_json_backup(tmp_path / name, payload)

    verified = await backup_mod.verify_backup_file(tmp_path / name)
    assert verified["ok"] is True
    assert verified["integrity"]["sha256"] == payload["integrity"]["sha256"]

    watched: list[tuple[str, ...]] = []
    from sidecar.tests.test_restore_atomic import _Pipe

    real_watch = _Pipe.watch

    async def _watch(self: Any, *keys: str) -> None:
        watched.append(tuple(keys))
        await real_watch(self, *keys)

    monkeypatch.setattr(_Pipe, "watch", _watch)

    out = await backup_mod.restore_backup(
        body=backup_mod.RestoreBody(filename=name, confirm=True),
        request=_request(),
        principal=SUPER,
    )
    assert out["status"] == "restored"
    assert out["counts"] == COUNTS
    assert r.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}
    assert r.data[GEN] == "1"
    flat = {k for group in watched for k in group}
    assert GEN in flat
    for live_key in LIVE:
        assert live_key in flat


@pytest.mark.asyncio
async def test_verify_fail_is_non_2xx_and_redis_unchanged(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    r = RestoreRedis()
    before = r.live()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())

    payload = {
        "version": 1,
        "redis_policies": dict(BACKUP_POLICIES),
        "manifest": {"redis_policies": COUNTS},
        "config_snapshot": {},
        "admin_audit_export": [],
    }
    payload["integrity"] = {"alg": "sha256", "sha256": "deadbeef" * 8}
    name = "swg-backup-20261210T081000Z-bad.json.gz"
    write_gzip_json_backup(tmp_path / name, payload)

    with pytest.raises(HTTPException) as exc:
        await backup_mod.verify_backup(
            body=backup_mod.VerifyBody(filename=name),
            request=_request(),
            principal=SUPER,
        )
    assert exc.value.status_code >= 400
    assert r.live() == before

    with pytest.raises(HTTPException) as exc2:
        await backup_mod.restore_backup(
            body=backup_mod.RestoreBody(filename=name, confirm=True),
            request=_request(),
            principal=SUPER,
        )
    assert exc2.value.status_code >= 400
    assert r.live() == before
    assert GEN not in r.data


@pytest.mark.asyncio
async def test_generation_non_integer_still_refused_pre_multi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: SET on policy_generation must fail before EXEC (existing WATCH path)."""
    rds = RestoreRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    before = rds.live()
    await rds.set(GEN, "regress-w4b-write-trap")
    with pytest.raises(backup_mod.RestoreRefused, match="(?i)policy_generation|integer|type"):
        await backup_mod._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    assert rds.live() == before
    assert rds.data[GEN] == "regress-w4b-write-trap"
    assert rds.staged_keys() == []


def test_create_embeds_integrity_sha256(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """New backups must carry integrity.sha256 so verify can check them."""
    _wire_backup_app(monkeypatch, tmp_path)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    with TestClient(app_main.app) as client:
        c1 = client.post("/api/backup/create", headers={"Authorization": f"Bearer {token}"})
    assert c1.status_code == 200, c1.text
    name = c1.json()["filename"]
    raw = gzip.decompress((tmp_path / name).read_bytes())
    data = json.loads(raw.decode("utf-8"))
    assert data["integrity"]["alg"] == "sha256"
    assert len(data["integrity"]["sha256"]) == 64
    expected = backup_mod.compute_backup_integrity_sha256(data)
    assert data["integrity"]["sha256"] == expected


def test_decompress_limited_rejects_oversize_before_json() -> None:
    """Gzip bomb defense must refuse during inflate, not after a full decompress+parse."""
    bomb = _gzip_bomb(compressed_cap=64 * 1024, target_raw=512 * 1024)
    with pytest.raises((ValueError, OSError, HTTPException, zlib.error)):
        backup_mod.decompress_gzip_limited(bomb, max_decompressed=256 * 1024)


# --------------------------------------------------------------------------- P2 symlink escape


@pytest.mark.asyncio
async def test_symlink_backup_refused_on_download_verify_restore(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Planted symlink to a file outside BACKUP_DIRECTORY is refused on all three routes."""
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    outside = tmp_path / "outside-secret.json.gz"
    payload = _valid_backup_payload()
    write_gzip_json_backup(outside, payload)
    name = "swg-backup-20261210T081000Z-link.json.gz"
    link = backup_dir / name
    link.symlink_to(outside)

    r = RestoreRedis()
    before = r.live()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(backup_dir))
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    trail = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())

    with pytest.raises(HTTPException) as dl:
        await backup_mod.download_backup(filename=name, request=_request(), principal=SUPER)
    assert dl.value.status_code == 400
    assert "symlink" in str(dl.value.detail).lower() or "regular" in str(dl.value.detail).lower()

    with pytest.raises(HTTPException) as vr:
        await backup_mod.verify_backup(
            body=backup_mod.VerifyBody(filename=name),
            request=_request(),
            principal=SUPER,
        )
    assert vr.value.status_code == 400

    with pytest.raises(HTTPException) as rs:
        await backup_mod.restore_backup(
            body=backup_mod.RestoreBody(filename=name, confirm=True),
            request=_request(),
            principal=SUPER,
        )
    assert rs.value.status_code == 400
    assert r.live() == before

    # Each refuse left an audit trail (started + failed, or started + completed with ok=false).
    actions = [row.get("action") for row in trail.rows]
    assert "backup_download" in actions
    assert "backup_verify" in actions
    assert "backup_restore" in actions
    verify_completed = [
        row
        for row in trail.rows
        if row.get("action") == "backup_verify" and (row.get("details") or {}).get("state") == "completed"
    ]
    assert verify_completed
    assert verify_completed[-1]["details"].get("ok") is False
    assert verify_completed[-1]["details"].get("reason")


@pytest.mark.asyncio
async def test_normal_backup_file_still_downloadable_and_verifiable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regular file under BACKUP_DIRECTORY still works after symlink guards."""
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    payload = _valid_backup_payload()
    name = "swg-backup-20261210T081000Z-plain.json.gz"
    write_gzip_json_backup(tmp_path / name, payload)

    verified = await backup_mod.verify_backup(
        body=backup_mod.VerifyBody(filename=name),
        request=_request(),
        principal=SUPER,
    )
    assert verified["ok"] is True
    path = backup_mod._resolve_backup_on_disk(name)
    assert path.is_file() and not path.is_symlink()


# --------------------------------------------------------------------------- P3 TOCTOU


@pytest.mark.asyncio
async def test_restore_uses_bytes_verified_not_swapped_reread(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """File swapped between verify and restore cannot be restored — single capped read."""
    r = RestoreRedis()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())

    good = {
        "version": 1,
        "redis_policies": dict(BACKUP_POLICIES),
        "manifest": {"redis_policies": COUNTS},
        "config_snapshot": {},
        "admin_audit_export": [],
    }
    good["integrity"] = {
        "alg": "sha256",
        "sha256": backup_mod.compute_backup_integrity_sha256(good),
    }
    evil_policies = {
        **dict(BACKUP_POLICIES),
        "blocklist": ["evil-swapped.example"],
        "whitelist": ["evil-allow.example"],
    }
    evil = {
        "version": 1,
        "redis_policies": evil_policies,
        "manifest": {
            "redis_policies": {
                **COUNTS,
                "blocklist": 1,
                "whitelist": 1,
            }
        },
        "config_snapshot": {},
        "admin_audit_export": [],
    }
    evil["integrity"] = {
        "alg": "sha256",
        "sha256": backup_mod.compute_backup_integrity_sha256(evil),
    }
    name = "swg-backup-20261210T081000Z-toctou.json.gz"
    path = tmp_path / name
    write_gzip_json_backup(path, good)
    good_bytes = path.read_bytes()
    write_gzip_json_backup(path, evil)
    evil_bytes = path.read_bytes()
    path.write_bytes(good_bytes)

    reads = {"n": 0}

    def flaky_reader(p: Path) -> bytes:
        reads["n"] += 1
        if reads["n"] == 1:
            return good_bytes
        return evil_bytes

    monkeypatch.setattr(backup_mod, "_read_backup_compressed", flaky_reader)

    out = await backup_mod.restore_backup(
        body=backup_mod.RestoreBody(filename=name, confirm=True),
        request=_request(),
        principal=SUPER,
    )
    assert out["status"] == "restored"
    assert reads["n"] == 1
    assert r.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}
    assert "evil-swapped.example" not in r.data.get(T + "swg:blocklist", set())
    assert "evil-allow.example" not in r.data.get(T + "swg:whitelist", set())
