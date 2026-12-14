"""Enterprise optimization — DLP custom regex rules and cache sync."""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.dlp.custom_rules import (
    compile_tenant_custom_rules,
    create_rule,
    get_active_rules_cached,
    invalidate_cache,
    validate_regex_pattern,
)
from sidecar.app.dlp.patterns import scan_text
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_dlp_streaming import _licensed_dlp_context
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


class _FakeRulesCollection:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.docs.append(dict(doc))

    def find(self, query: dict[str, Any]):
        tenant = query.get("tenant_id")
        active_only = query.get("is_active") is True

        class _Cursor:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows

            def sort(self, key: str, direction: int):
                reverse = direction == -1
                self._rows.sort(key=lambda d: d.get(key) or "", reverse=reverse)
                return self

            def __aiter__(self):
                self._iter = iter(self._rows)
                return self

            async def __anext__(self):
                try:
                    return next(self._iter)
                except StopIteration as exc:
                    raise StopAsyncIteration from exc

        rows = [d for d in self.docs if d.get("tenant_id") == tenant]
        if active_only:
            rows = [d for d in rows if d.get("is_active", True)]
        return _Cursor(rows)

    async def find_one_and_update(self, filt: dict[str, Any], upd: dict[str, Any], **_kw: Any):
        for doc in self.docs:
            if doc.get("tenant_id") == filt.get("tenant_id") and doc.get("rule_id") == filt.get("rule_id"):
                doc.update(upd.get("$set", {}))
                return doc
        return None

    async def delete_one(self, filt: dict[str, Any]):
        before = len(self.docs)
        self.docs = [
            d
            for d in self.docs
            if not (d.get("tenant_id") == filt.get("tenant_id") and d.get("rule_id") == filt.get("rule_id"))
        ]
        return type("R", (), {"deleted_count": before - len(self.docs)})()


@pytest.fixture
def rules_store(monkeypatch: pytest.MonkeyPatch, fake_redis: FakeRedis) -> _FakeRulesCollection:
    coll = _FakeRulesCollection()
    database_mod.dlp_custom_rules_collection = coll
    database_mod.redis_client = fake_redis
    app_main.database.dlp_custom_rules_collection = coll
    app_main.database.redis_client = fake_redis
    monkeypatch.setattr(config_mod, "DLP_CUSTOM_RULES_CACHE_TTL", 60)
    return coll


def test_validate_regex_pattern_rejects_invalid() -> None:
    with pytest.raises(ValueError, match="invalid regex"):
        validate_regex_pattern("([unclosed")


def test_validate_regex_pattern_accepts_corporate_id() -> None:
    compiled = validate_regex_pattern(r"ACME-ID-\d{5}")
    assert compiled.search("employee ACME-ID-12345 ok")


@pytest.mark.asyncio
async def test_create_rule_populates_cache(rules_store: _FakeRulesCollection, fake_redis: FakeRedis) -> None:
    await create_rule(
        tenant_id="t-acme",
        name="ACME Employee ID",
        regex_pattern=r"ACME-ID-\d{5}",
        risk_level="high",
    )
    cached = await get_active_rules_cached("t-acme")
    assert len(cached) == 1
    assert cached[0]["regex_pattern"] == r"ACME-ID-\d{5}"
    raw = fake_redis.kv.get("swg:dlp:custom_rules:t-acme")
    assert raw is not None


@pytest.mark.asyncio
async def test_compile_tenant_custom_rules_blocks_on_match(rules_store: _FakeRulesCollection) -> None:
    await create_rule(
        tenant_id="t-acme",
        name="ACME Employee ID",
        regex_pattern=r"ACME-ID-\d{5}",
        risk_level="high",
    )
    patterns = await compile_tenant_custom_rules("t-acme")
    hits = scan_text("badge ACME-ID-90210 assigned", tenant_id="t-acme", custom_patterns=patterns)
    assert hits
    assert hits[0].signature_id.startswith("CUSTOM_")


@pytest.mark.asyncio
async def test_invalidate_cache_forces_mongo_reload(rules_store: _FakeRulesCollection, fake_redis: FakeRedis) -> None:
    await create_rule(
        tenant_id="t-acme",
        name="Rule A",
        regex_pattern=r"SECRET-\d+",
        risk_level="medium",
    )
    await get_active_rules_cached("t-acme")
    fake_redis.kv["swg:dlp:custom_rules:t-acme"] = json.dumps([])
    await invalidate_cache("t-acme")
    reloaded = await get_active_rules_cached("t-acme")
    assert len(reloaded) == 1


def test_post_custom_rule_api_validates_regex(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
    rules_store: _FakeRulesCollection,
) -> None:
    from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    # F-112: creating a rule writes the admin trail (started+completed).
    monkeypatch.setattr(database_mod, "admin_audit_collection", MemColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", MemMeta())

    async def _ctx(*_a: Any, **_k: Any):
        return _licensed_dlp_context()

    monkeypatch.setattr("sidecar.app.licensing.guard.resolve_license_context", _ctx)
    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _ctx)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    bad = client.post(
        "/api/admin/dlp/rules",
        json={"name": "Bad", "regex_pattern": "(", "risk_level": "high"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert bad.status_code == 400

    ok = client.post(
        "/api/admin/dlp/rules",
        json={"name": "ACME ID", "regex_pattern": r"ACME-ID-\d{5}", "risk_level": "high"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert ok.status_code == 200
    assert ok.json()["rule"]["name"] == "ACME ID"

    listed = client.get("/api/admin/dlp/rules", headers={"Authorization": f"Bearer {tok}"})
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
