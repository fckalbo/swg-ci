"""M3 PR9 — OPA/CASB/packs/audit/fleet honesty + CLI (no live HA)."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.m3 import casb, packs
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


class _FakeColl:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def find_one(self, q):
        for d in self.docs:
            if all(d.get(k) == v for k, v in q.items()):
                return d
        return None

    async def update_one(self, q, ops, upsert=False):
        doc = await self.find_one(q)
        if doc is None:
            if not upsert:
                return
            doc = dict(q)
            if "$setOnInsert" in ops:
                doc.update(ops["$setOnInsert"])
            self.docs.append(doc)
        if "$set" in ops:
            doc.update(ops["$set"])

    async def insert_one(self, doc):
        self.docs.append(dict(doc))

    async def count_documents(self, q):
        return sum(1 for d in self.docs if all(d.get(k) == v for k, v in q.items()))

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

        matched = [d for d in self.docs if all(d.get(k) == v for k, v in q.items())]
        return C(matched)


def test_casb_status_disabled(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config, "FF_CASB_ENABLED", False)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/security/casb/status")
            assert r.status_code == 200
            assert r.json()["status"] == "not_configured"
            sites = client.get("/api/v1/fleet/sites")
            assert sites.json()["status"] == "not_configured"
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


@pytest.mark.asyncio
async def test_casb_decide_and_pack_import(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rules = _FakeColl()
    packs_coll = _FakeColl()
    monkeypatch.setattr(database, "casb_rules_collection", rules)
    monkeypatch.setattr(database, "policy_packs_collection", packs_coll)
    yaml_text = (ROOT / "config" / "policy-packs" / "lab-demo.yaml").read_text(encoding="utf-8")
    doc = await packs.import_pack_yaml(yaml_text, tenant_id="global")
    assert doc["pack_id"] == "lab-demo"
    assert doc["rules_applied"] >= 1
    decided = await casb.decide(host="dropbox.com", path="/upload/x", tenant_id="global")
    assert decided["matched"] is True
    assert decided["action"] == "block_upload"


def test_casb_api_when_enabled(monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path) -> None:
    rules = _FakeColl()
    packs_coll = _FakeColl()
    bundles = _FakeColl()
    monkeypatch.setattr(database, "casb_rules_collection", rules)
    monkeypatch.setattr(database, "policy_packs_collection", packs_coll)
    monkeypatch.setattr(database, "audit_bundles_collection", bundles)
    monkeypatch.setattr(database, "investigation_cases_collection", _FakeColl())
    monkeypatch.setattr(database, "dlp_events_collection", _FakeColl())
    monkeypatch.setattr(config, "FF_CASB_ENABLED", True)
    monkeypatch.setattr(config, "FF_POLICY_PACKS_ENABLED", True)
    monkeypatch.setattr(config, "FF_AUDIT_BUNDLE_ENABLED", True)
    monkeypatch.setattr(config, "FF_OPA_ENABLED", True)
    monkeypatch.setattr(config, "AUDIT_BUNDLE_DIR", str(tmp_path))
    monkeypatch.setattr(config, "POLICY_PACK_LAB_DEMO_PATH", str(ROOT / "config/policy-packs/lab-demo.yaml"))
    monkeypatch.setattr(
        "sidecar.app.m3.opa_client.ping_opa",
        AsyncMock(return_value=True),
    )
    monkeypatch.setattr(
        "sidecar.app.m3.opa_client.evaluate",
        AsyncMock(return_value={"allow": True, "reason": None, "fail_open": False}),
    )
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            demo = client.post("/api/v1/policy/import-pack/lab-demo")
            assert demo.status_code == 200, demo.text
            d = client.post("/api/v1/policy/casb", json={"host": "drive.google.com", "path": "/"})
            assert d.status_code == 200
            assert d.json()["action"] in ("allow_view", "allow")
            opa = client.get("/api/v1/opa/status")
            assert opa.json()["opa_up"] is True
            bundle = client.post("/api/v1/audit/bundle", json={})
            assert bundle.status_code == 200, bundle.text
            assert bundle.json()["bundle"]["sha256"]
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_opa_never_publishes_8181() -> None:
    lab = ROOT / "docker-compose.lab-appliance.yml"
    text = lab.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  opa:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "opa service missing"
    block = "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )
    assert "ports:" not in block
    assert "0.0.0.0:8181" not in block or "ports:" not in block


def test_cli_m3_parsers_require_confirm() -> None:
    spec = importlib.util.spec_from_file_location("swg_admin_m3", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod.build_parser()
    assert parser.parse_args(["show", "casb", "status"]).show_casb_cmd == "status"
    assert parser.parse_args(["show", "opa", "status"]).show_opa_cmd == "status"
    assert parser.parse_args(["show", "packs"]).show_cmd == "packs"
    assert parser.parse_args(["show", "sites"]).show_cmd == "sites"
    demo = parser.parse_args(["configure", "packs", "import-demo"])
    assert demo.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_packs(demo)
    ab = parser.parse_args(["configure", "audit-bundle", "create"])
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_audit_bundle(ab)


def test_cli_help_lists_m3() -> None:
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    for verb in ("casb", "opa", "packs", "sites", "audit-bundle"):
        assert verb in show.stdout
