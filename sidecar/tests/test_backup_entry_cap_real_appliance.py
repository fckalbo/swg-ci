"""proof33 DRILL-BACKUP: a backup the appliance makes of itself must verify and restore.

Live finding (Lite run 4, 2026-12-16): a fresh box holds the Tranco allow list (1,000,003 names)
plus the domain block feed (90,767 names). ``POST /api/backup/create`` wrote the file, then verify
and restore both answered 413 "Backup exceeds entry-count cap": the fixed 500,000 cap sat below
what the product's own default feeds produce. The count itself was right.

These tests build that box (same list sizes, 2,000 audit rows), make the backup through the real
create route, then verify and restore it through the real routes. A hostile upload above the cap
is still refused with nothing written, and a box above the cap is told so at create time instead
of getting a file it can never restore.
"""

from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi import HTTPException

from sidecar.app import backup_api
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.tests.test_restore_atomic import GEN, SUPER, T, _request, rds, trail  # noqa: F401

# proof33 Lite run 4, backup-create.json counts.
PROOF33_WHITELIST = 1_000_003
PROOF33_BLOCKLIST = 90_767
AUDIT_ROWS = 2_000


def _allow_names(n: int) -> set[str]:
    # ~22 chars each: longer than the Tranco average, so the byte numbers are conservative.
    return {f"site{i:07d}.example-{i % 97}.com" for i in range(n)}


def _block_names(n: int) -> set[str]:
    return {f"ads{i:06d}.tracker-{i % 89}.net" for i in range(n)}


class _Meta:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def insert_one(self, doc: dict) -> None:
        self.docs.append(dict(doc))


def _seed_proof33_box(rds, trail, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Meta:  # noqa: F811
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    rds.data[T + "swg:whitelist"] = _allow_names(PROOF33_WHITELIST)
    rds.data[T + "swg:blocklist"] = _block_names(PROOF33_BLOCKLIST)
    for k in ("swg:overrides", "swg:active_wildcards", "swg:active_wildcard_bases", "swg:wildcard_meta"):
        rds.data.pop(T + k, None)
    t0 = datetime(2026, 12, 16, tzinfo=timezone.utc)
    trail.rows.extend(
        {
            "_id": ObjectId(),
            "timestamp": t0 - timedelta(seconds=i),
            "user_id": "it-admin",
            "action": "blocklist_add",
            "details": {"domain": f"d{i}.example", "state": "completed"},
        }
        for i in range(AUDIT_ROWS + 500)  # more rows than one backup exports
    )
    meta = _Meta()
    monkeypatch.setattr(database_mod, "backups_meta_collection", meta)
    return meta


@pytest.mark.asyncio
async def test_proof33_sized_backup_creates_verifies_and_restores(rds, trail, tmp_path, monkeypatch) -> None:  # noqa: F811
    _seed_proof33_box(rds, trail, tmp_path, monkeypatch)

    created = await backup_api.create_backup(request=_request(), principal=SUPER)
    assert created["counts"]["whitelist"] == PROOF33_WHITELIST
    assert created["counts"]["blocklist"] == PROOF33_BLOCKLIST
    name = created["filename"]
    compressed = (tmp_path / name).read_bytes()
    raw = gzip.decompress(compressed)
    # Byte headroom on a proof33-sized box (numbers quoted in the report).
    assert len(compressed) < backup_api.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES
    assert len(raw) < backup_api.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES
    print(f"proof33-sized backup: compressed={len(compressed)} inflated={len(raw)}")

    verified = await backup_api.verify_backup(
        body=backup_api.VerifyBody(filename=name), request=_request(), principal=SUPER
    )
    assert verified["status"] == "ok"
    assert verified["entry_count"] == PROOF33_WHITELIST + PROOF33_BLOCKLIST + AUDIT_ROWS

    # Restore must put back exactly what was saved, even after the lists changed.
    rds.data[T + "swg:blocklist"] = {"only-this.example"}
    out = await backup_api.restore_backup(
        body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
    )
    assert out["status"] == "restored"
    assert out["manifest_check"] == "passed"
    assert out["counts"]["whitelist"] == PROOF33_WHITELIST
    assert out["counts"]["blocklist"] == PROOF33_BLOCKLIST
    assert rds.data[T + "swg:blocklist"] == _block_names(PROOF33_BLOCKLIST)
    assert len(rds.data[T + "swg:whitelist"]) == PROOF33_WHITELIST
    assert rds.data[GEN] == "1"


def test_count_is_policy_entries_plus_audit_rows_only() -> None:
    payload = {
        "version": 1,
        "redis_policies": {
            "tenant_id": "global",
            "whitelist": ["a.example", "b.example", "c.example"],
            "blocklist": ["x.example"],
            "overrides": {"o.example": "allow"},
            "active_wildcards": ["*.w.example"],
            "active_wildcard_bases": ["w.example"],
            "wildcard_meta": {"*.w.example": '{"by":"qa"}'},
        },
        "manifest": {"redis_policies": {"whitelist": 3}},
        "config_snapshot": {"DEV_MODE": False, "JWT_ALGORITHM": "RS256"},
        "admin_audit_export": [{"action": "a"}, {"action": "b"}],
        "ai_guard_policy": {"apps": {"poe": {"mode": "block"}}},
    }
    # 3 + 1 + 1 + 1 + 1 + 1 policy entries + 2 audit rows; strings/bytes/other fields never count.
    assert backup_api.count_backup_entries(payload) == 10


def test_default_entry_cap_covers_the_appliance_feeds_with_headroom(monkeypatch: pytest.MonkeyPatch) -> None:
    feeds = config_mod.WHITELIST_TRANCO_MAX_DOMAINS + config_mod.DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS
    cap = backup_api.default_backup_max_entries()
    assert cap >= feeds + backup_api.BACKUP_AUDIT_EXPORT_LIMIT + backup_api.BACKUP_ENTRY_HEADROOM
    assert cap >= PROOF33_WHITELIST + PROOF33_BLOCKLIST + AUDIT_ROWS
    # An operator who raises a feed limit raises the cap with it.
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_MAX_DOMAINS", 3_000_000)
    assert backup_api.default_backup_max_entries() == 3_000_000 + 200_000 + 2_000 + 500_000


def test_hostile_upload_above_the_entry_cap_is_refused_and_nothing_written(tmp_path: Path) -> None:
    cap = backup_api.BACKUP_UPLOAD_MAX_ENTRIES
    assert cap == backup_api.default_backup_max_entries()  # no env override in the test image
    payload = {
        "version": 1,
        "redis_policies": {
            "tenant_id": "global",
            "whitelist": [f"h{i}" for i in range(cap + 1)],
            "blocklist": [],
            "overrides": {},
            "active_wildcards": [],
            "active_wildcard_bases": [],
            "wildcard_meta": {},
        },
    }
    blob = gzip.compress(json.dumps(payload).encode("utf-8"), compresslevel=1)
    assert len(blob) < backup_api.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES  # gets past the byte caps
    name = "swg-backup-20261216T000000Z-hostile.json.gz"
    dest = tmp_path / name
    with pytest.raises(HTTPException) as exc:
        backup_api._upload_write(blob, dest, name)
    assert exc.value.status_code == 413
    assert "entry-count cap" in str(exc.value.detail)
    assert list(tmp_path.iterdir()) == []


def test_hostile_gzip_bomb_is_refused_at_default_caps() -> None:
    target = backup_api.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES + 1024
    blob = gzip.compress(b" " * target, compresslevel=9)
    assert len(blob) < backup_api.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES
    with pytest.raises(ValueError, match="exceeds size cap"):
        backup_api.decompress_gzip_limited(blob, max_decompressed=backup_api.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES)


@pytest.mark.asyncio
async def test_box_above_the_cap_is_told_at_create_and_gets_no_file(rds, trail, tmp_path, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    meta = _Meta()
    monkeypatch.setattr(database_mod, "backups_meta_collection", meta)
    monkeypatch.setattr(backup_api, "BACKUP_UPLOAD_MAX_ENTRIES", 5)  # LIVE fixture holds 9 entries
    with pytest.raises(HTTPException) as exc:
        await backup_api.create_backup(request=_request(), principal=SUPER)
    assert exc.value.status_code == 413
    assert "Backup not written" in str(exc.value.detail)
    assert list(tmp_path.iterdir()) == []
    assert meta.docs == []
