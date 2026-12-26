"""F — auditor file polish: preview fields + check-value honesty (W10 A10: no lab signature)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config, database
from sidecar.app.m3 import audit_bundle


class _FakeColl:
    def __init__(self, docs=None):
        self._docs = list(docs or [])
        self.inserted = []

    async def count_documents(self, _q):
        return len(self._docs)

    def find(self, _q=None):
        return self

    def sort(self, *_a, **_k):
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __aiter__(self):
        self._it = iter(self._docs)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration as exc:
            raise StopAsyncIteration from exc

    async def insert_one(self, doc):
        self.inserted.append(doc)


@pytest.mark.asyncio
async def test_collect_preview_has_buyer_fields(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(database, "investigation_cases_collection", _FakeColl([{"status": "open"}]))
    monkeypatch.setattr(database, "dlp_events_collection", _FakeColl([{}, {}]))
    monkeypatch.setattr(database, "dlp_cases_collection", _FakeColl([{}]))
    monkeypatch.setattr(database, "policy_packs_collection", _FakeColl([]))
    monkeypatch.setattr(database, "casb_rules_collection", _FakeColl([]))
    monkeypatch.setattr(database, "backups_meta_collection", _FakeColl([{"filename": "swg-backup-x.json.gz", "size_bytes": 12}]))
    monkeypatch.setattr(database, "admin_audit_collection", _FakeColl([
        {"tenant_id": "global", "action": "policy.whitelist.add", "timestamp": None, "actor": "admin"}
    ]))
    monkeypatch.setattr(database, "mongo_collection", _FakeColl([{"verdict": "allow"}, {"verdict": "block"}]))
    monkeypatch.setattr(database, "redis_client", None)
    monkeypatch.setattr(config, "FF_AUDIT_BUNDLE_ENABLED", True)

    prev = await audit_bundle.collect_preview(tenant_id="global")
    assert prev["assembly"] == "v1-lc-b"  # preview marker (audit_bundle.collect_preview)
    assert "not HSM" in prev["honesty"]
    assert "HSM" in prev["signer"]["honesty"]
    assert prev["counts"]["investigation_cases"] == 1
    assert prev["counts"]["dlp_events"] == 2
    assert isinstance(prev["policy_backups"], list)
    assert isinstance(prev["policy_diffs"], list)
    assert "visits" in prev


@pytest.mark.asyncio
async def test_build_bundle_lab_marker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(database, "investigation_cases_collection", _FakeColl([]))
    monkeypatch.setattr(database, "dlp_events_collection", _FakeColl([]))
    monkeypatch.setattr(database, "dlp_cases_collection", _FakeColl([]))
    monkeypatch.setattr(database, "policy_packs_collection", _FakeColl([]))
    monkeypatch.setattr(database, "casb_rules_collection", _FakeColl([]))
    monkeypatch.setattr(database, "backups_meta_collection", _FakeColl([]))
    monkeypatch.setattr(database, "admin_audit_collection", _FakeColl([]))
    monkeypatch.setattr(database, "mongo_collection", _FakeColl([]))
    monkeypatch.setattr(database, "redis_client", None)
    bundles = _FakeColl([])
    monkeypatch.setattr(database, "audit_bundles_collection", bundles)
    monkeypatch.setattr(config, "AUDIT_BUNDLE_DIR", str(tmp_path))
    monkeypatch.setattr(config, "FF_AUDIT_BUNDLE_ENABLED", True)
    monkeypatch.setattr(audit_bundle, "bump_bundle", lambda *_a, **_k: None)

    meta = await audit_bundle.build_bundle(tenant_id="global", created_by="test")
    # W10 A10 (decision 10): a check value (SHA-256 of the file), no salted "signature", no alias.
    assert meta["check_alg"] == "sha256"
    assert meta["check_value"] == hashlib.sha256((tmp_path / meta["filename"]).read_bytes()).hexdigest()
    assert meta["format_version"] == 2
    assert "signature" not in meta and "signature_alg" not in meta
    assert meta["assembly"] == "v1-auditor-f"
    assert "not HSM" in meta["honesty"]
    assert (tmp_path / meta["filename"]).is_file()
    assert bundles.inserted
