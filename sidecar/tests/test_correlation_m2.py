"""M2 correlator — investigation_cases upsert + API honesty (no live HA)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.correlation import store
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


class _FakeCasesColl:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def find_one(self, q):
        for d in self.docs:
            ok = True
            for k, v in q.items():
                if d.get(k) != v and not (k == "_id" and d.get("_id") == v):
                    ok = False
                    break
            if ok:
                return d
        return None

    async def insert_one(self, doc):
        from bson import ObjectId

        doc = dict(doc)
        doc["_id"] = ObjectId()
        self.docs.append(doc)
        return type("R", (), {"inserted_id": doc["_id"]})()

    async def update_one(self, q, ops):
        doc = await self.find_one(q)
        if not doc:
            return
        if "$set" in ops:
            doc.update(ops["$set"])
        if "$push" in ops:
            push = ops["$push"].get("timeline")
            if isinstance(push, dict) and "$each" in push:
                doc.setdefault("timeline", []).extend(push["$each"])
                slice_n = push.get("$slice")
                if slice_n:
                    doc["timeline"] = doc["timeline"][slice_n:]
            elif push:
                doc.setdefault("timeline", []).append(push)
        if "$addToSet" in ops:
            for k, v in ops["$addToSet"].items():
                cur = doc.setdefault(k, [])
                if v not in cur:
                    cur.append(v)

    def find(self, q):
        class C:
            def __init__(self, docs):
                self._docs = docs

            def sort(self, *_a, **_k):
                return self

            def limit(self, n):
                self._docs = self._docs[:n]
                return self

            def __aiter__(self):
                async def gen():
                    for d in self._docs:
                        yield d

                return gen()

        matched = []
        for d in self.docs:
            if all(d.get(k) == v for k, v in q.items()):
                matched.append(d)
        return C(matched)


@pytest.mark.asyncio
async def test_upsert_from_event_merges_timeline(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    d1 = await store.upsert_from_event(
        {
            "trace_id": "abc123",
            "tenant_id": "global",
            "kind": "dns.block",
            "host": "evil.example",
            "summary": "blocked",
            "ts": 1.0,
        }
    )
    assert d1 is not None
    d2 = await store.upsert_from_event(
        {
            "trace_id": "abc123",
            "tenant_id": "global",
            "kind": "scan.infected",
            "sha256": "deadbeef",
            "signature": "Eicar",
            "summary": "malware",
            "ts": 2.0,
            "person": "alice",
        }
    )
    assert d2["person"] == "alice"
    assert "evil.example" in d2["hosts"]
    assert any(e.get("kind") == "scan.infected" for e in d2["timeline"])
    assert len(coll.docs) == 1


def test_cases_list_api(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    monkeypatch.setattr(config, "FF_CORRELATOR_ENABLED", True)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/cases")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["ff_correlator_enabled"] is True
            assert body["count"] == 0
            seed = client.post(
                "/api/v1/cases/seed",
                json={"host": "phish.example", "person": "bob", "summary": "seed"},
            )
            assert seed.status_code == 200, seed.text
            listed = client.get("/api/v1/cases")
            assert listed.json()["count"] >= 1
            phish = client.get("/api/v1/security/phish/status")
            assert phish.status_code == 200
            body_p = phish.json()
            assert body_p.get("mode") == "warn_only"
            assert body_p.get("claims", {}).get("block_by_default") is False
            hon = body_p.get("honesty") or ""
            assert "Fully secure" in hon
            assert "Does not claim" in hon or "does not claim" in hon.lower()
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_cli_show_cases_parser() -> None:
    spec = importlib.util.spec_from_file_location("swg_admin_m2", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod.build_parser()
    a = parser.parse_args(["show", "cases"])
    assert a.show_cmd == "cases"
    b = parser.parse_args(["show", "cases", "deadbeefdeadbeefdeadbeef"])
    assert b.case_args[0].startswith("deadbeef")
    seed = parser.parse_args(["configure", "cases", "seed"])
    assert seed.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_cases(seed)


def test_cli_help_lists_cases() -> None:
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    assert "cases" in show.stdout
