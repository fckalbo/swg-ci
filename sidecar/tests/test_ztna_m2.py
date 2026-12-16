"""M2 PR8 — Pomerium ZTNA APIs + CLI honesty (no live HA)."""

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
from sidecar.app.ztna import store
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


class _FakeZtnaColl:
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

    async def delete_one(self, q):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not all(d.get(k) == v for k, v in q.items())]
        return type("R", (), {"deleted_count": before - len(self.docs)})()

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


@pytest.mark.asyncio
async def test_upsert_and_list_apps(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeZtnaColl()
    monkeypatch.setattr(database, "ztna_apps_collection", coll)
    doc = await store.upsert_app(
        app_id="timesheets",
        name="Timesheets",
        from_url="https://192.168.122.79:8445",
        to_url="http://ztna-demo-app:80",
        allowed_domains=["ai-swg.local"],
    )
    assert doc is not None
    assert doc["app_id"] == "timesheets"
    listed = await store.list_apps()
    assert len(listed) == 1


def test_ztna_status_module_off(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """FF_ZTNA_ENABLED off means the ztna module is off: 409 module_off, not a fake status."""
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", False)
    monkeypatch.delenv("FF_ZTNA_ENABLED", raising=False)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/ztna/status")
            assert r.status_code == 409, r.text
            assert r.json()["detail"]["code"] == "module_off"
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_ztna_status_disabled(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """Module listed on by deploy but the FF flag off: the route answers honestly."""
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core,ztna")
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", False)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/ztna/status")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["status"] == "not_configured"
            assert body["ff_ztna_enabled"] is False
            assert body["engine"] == "pomerium"
            assert "Headscale" in body["honesty"] or "headscale" in body["honesty"].lower() or "Headscale" in body["honesty"]
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_ztna_upsert_when_enabled(monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path) -> None:
    coll = _FakeZtnaColl()
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "shared_secret").write_text("fixture-shared-secret-value-32bytes==\n", encoding="utf-8")
    (secrets / "cookie_secret").write_text("fixture-cookie-secret-value-32bytes==\n", encoding="utf-8")
    (secrets / "oidc_client_secret").write_text("fixture-oidc-client-secret-value-xx\n", encoding="utf-8")
    monkeypatch.setattr(database, "ztna_apps_collection", coll)
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", True)
    monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(tmp_path / "config.yaml"))
    monkeypatch.setattr(config, "POMERIUM_CONFIG_TEMPLATE", "")
    monkeypatch.setattr(config, "POMERIUM_SECRETS_DIR", str(secrets))
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET_FILE", "")
    monkeypatch.setattr(config, "SWG_MGMT_IP", "10.0.0.50")
    monkeypatch.setattr(config, "SWG_DATA_IP", "10.0.0.51")
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium",
        AsyncMock(return_value=True),
    )
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    # Compile path is exercised; grant/seed soft-fail is gone (Slice B hard-fail).
    monkeypatch.setattr(
        "sidecar.app.access.compile.compile_tenant",
        AsyncMock(return_value={"ok": True}),
    )
    try:
        with TestClient(app_main.app) as client:
            upsert = client.post(
                "/api/v1/ztna/apps",
                json={
                    "app_id": "timesheets",
                    "name": "Timesheets",
                    "from_url": "https://10.0.0.51:8445",
                    "to_url": "http://ztna-demo-app:80",
                    "allowed_domains": [],
                },
            )
            assert upsert.status_code == 200, upsert.text
            apps = client.get("/api/v1/ztna/apps")
            assert apps.status_code == 200
            assert apps.json()["count"] >= 1
            st = client.get("/api/v1/ztna/status")
            assert st.json()["ff_ztna_enabled"] is True
            # access_enforced is a separate field from process status=ok
            assert "access_enforced" in st.json()
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_cli_ztna_parser_requires_confirm() -> None:
    spec = importlib.util.spec_from_file_location("swg_admin_ztna", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod.build_parser()
    a = parser.parse_args(["show", "ztna", "status"])
    assert a.show_ztna_cmd == "status"
    seed = parser.parse_args(["configure", "ztna", "seed-demo"])
    assert seed.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_ztna(seed)


def test_cli_help_lists_ztna() -> None:
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    assert "ztna" in show.stdout
    cfg = subprocess.run(
        [sys.executable, str(CLI), "configure", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg.returncode == 0
    assert "ztna" in cfg.stdout
