"""PR13 — single-case evidence ZIP export."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.correlation import case_export, store
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan
from sidecar.tests.test_correlation_m2 import _FakeCasesColl

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


@pytest.mark.asyncio
async def test_pr13_build_case_bundle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    monkeypatch.setattr(database, "audit_bundles_collection", None)
    monkeypatch.setattr(config, "AUDIT_BUNDLE_DIR", str(tmp_path))
    await store.upsert_from_event(
        {
            "trace_id": "export-trace-1",
            "tenant_id": "global",
            "kind": "scan.infected",
            "person": "alice",
            "device_id": "WIN11-01",
            "sha256": "deadbeefdeadbeefdeadbeefdeadbeef",
            "signature": "Eicar",
            "verdict": "infected",
            "summary": "malware",
            "ts": 1.0,
        }
    )
    doc = await store.get_by_trace("global", "export-trace-1")
    assert doc is not None and doc.get("_id")
    case_id = str(doc["_id"])
    meta = await case_export.build_case_bundle(case_id=case_id, tenant_id="global")
    assert meta["sha256"]
    assert "SIEM" in meta["honesty"] or "not a SIEM" in meta["honesty"].lower() or "Not a SIEM" in meta["honesty"]
    assert "HSM" in meta["honesty"]
    assert "WORM" not in meta["honesty"] or "not WORM" in meta["honesty"]
    path = tmp_path / "cases" / meta["filename"]
    assert path.is_file()
    raw = path.read_bytes()
    with zipfile.ZipFile(BytesIO(raw)) as zf:
        names = set(zf.namelist())
        assert "summary.json" in names
        assert "README.txt" in names
        summary = zf.read("summary.json").decode()
        assert "deadbeef" in summary
        assert "alice" in summary
        assert "Fully secure" not in summary


def test_pr13_export_api(monkeypatch: pytest.MonkeyPatch, jwt_key_paths, tmp_path: Path) -> None:
    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    monkeypatch.setattr(database, "audit_bundles_collection", None)
    monkeypatch.setattr(config, "AUDIT_BUNDLE_DIR", str(tmp_path))
    monkeypatch.setattr(config, "FF_CORRELATOR_ENABLED", True)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            seed = client.post(
                "/api/v1/cases/seed",
                json={
                    "kind": "scan.infected",
                    "person": "bob",
                    "device_id": "WIN11-02",
                    "sha256": "aabbccddeeff00112233445566778899aabbccdd",
                    "signature": "Eicar",
                    "verdict": "infected",
                    "summary": "pr13",
                },
            )
            assert seed.status_code == 200, seed.text
            case_id = seed.json()["case"]["case_id"]
            exp = client.post(f"/api/v1/cases/{case_id}/export")
            assert exp.status_code == 200, exp.text
            # W10 A37 (B-152): the answer is the ZIP itself, not its metadata.
            assert exp.headers["content-type"] == "application/zip"
            assert exp.headers["x-amastan-check-value"] == hashlib.sha256(exp.content).hexdigest()
            with zipfile.ZipFile(BytesIO(exp.content)) as zf:
                summary = json.loads(zf.read("summary.json"))
            assert summary["case_id"] == case_id
            assert "Fully secure" not in summary["honesty"]
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_pr13_cli_export_requires_confirm() -> None:
    spec = importlib.util.spec_from_file_location("swg_admin_pr13", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod.build_parser()
    a = parser.parse_args(["configure", "cases", "export", "deadbeefdeadbeefdeadbeef"])
    assert a.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_cases(a)
