"""PR11 Case Assembly v1 — person+PC+site+file timeline (correlator-only upserts)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.correlation import store
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan
from sidecar.tests.test_correlation_m2 import _FakeCasesColl

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


@pytest.mark.asyncio
async def test_pr11_assembly_merges_dns_av_pilot(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    tid = "trace-assembly-1"
    await store.upsert_from_event(
        {
            "trace_id": tid,
            "tenant_id": "global",
            "kind": "dns.block",
            "host": "evil.example",
            "qname": "evil.example",
            "person": "alice",
            "device_id": "WIN11-01",
            "site": "lab-single",
            "summary": "DNS block",
            "ts": 1.0,
        }
    )
    await store.upsert_from_event(
        {
            "trace_id": tid,
            "tenant_id": "global",
            "kind": "scan.infected",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb924",
            "signature": "Eicar-Test-Signature",
            "verdict": "infected",
            "summary": "malware",
            "ts": 2.0,
        }
    )
    doc = await store.upsert_from_event(
        {
            "trace_id": tid,
            "tenant_id": "global",
            "kind": "pilot.heartbeat",
            "device_id": "WIN11-01",
            "hostname": "WIN11-WORKSTATION",
            "person": "alice",
            "site": "lab-single",
            "summary": "pilot",
            "ts": 3.0,
        }
    )
    assert doc is not None
    ser = store.serialize_case(doc)
    assert ser["person"] == "alice"
    assert ser["device_id"] == "WIN11-01"
    assert ser["hostname"] == "WIN11-WORKSTATION"
    assert ser["site"] == "lab-single"
    assert "evil.example" in ser["hosts"]
    assert "evil.example" in ser["qnames"]
    assert any(f.get("sha256", "").startswith("e3b0") for f in ser["files"])
    assert any(f.get("verdict") == "infected" for f in ser["files"])
    assert "dns" in ser["sources"] and "av" in ser["sources"] and "pilot" in ser["sources"]
    assert ser["timeline_by_source"]["dns"]
    assert ser["timeline_by_source"]["av"]
    assert ser["timeline_by_source"]["pilot"]
    honesty = ser.get("honesty") or ""
    assert "Fully secure" not in honesty
    assert "Protected estate" not in honesty
    assert "CRM" in honesty  # explicit non-claim
    assert len(coll.docs) == 1


def test_pr11_cases_detail_api_assembly_fields(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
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
                    "host": "malware.example",
                    "person": "bob",
                    "device_id": "WIN11-02",
                    "hostname": "bob-pc",
                    "sha256": "aabbccddeeff00112233445566778899",
                    "signature": "Eicar",
                    "verdict": "infected",
                    "summary": "pr11 seed",
                    "trace_id": "fixedtracepr11assembly01",
                },
            )
            assert seed.status_code == 200, seed.text
            body = seed.json()
            assert body.get("assembly") == "v1"
            case = body["case"]
            assert case["person"] == "bob"
            assert case["device_id"] == "WIN11-02"
            assert case["timeline_by_source"]["av"]
            case_id = case["case_id"]
            detail = client.get(f"/api/v1/cases/{case_id}")
            assert detail.status_code == 200
            got = detail.json()["case"]
            assert got["assembly"] == "v1-lc-b"  # current case-assembly marker (correlation/store.py)
            assert got["files"]
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_pr11_cli_show_cases_detail() -> None:
    spec = importlib.util.spec_from_file_location("swg_admin_pr11", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod.build_parser()
    a = parser.parse_args(["show", "cases", "detail", "deadbeefdeadbeefdeadbeef"])
    assert a.case_args == ["detail", "deadbeefdeadbeefdeadbeef"]
    b = parser.parse_args(["show", "cases", "deadbeefdeadbeefdeadbeef"])
    assert b.case_args == ["deadbeefdeadbeefdeadbeef"]


def test_pr11_source_tab_mapping() -> None:
    assert store.source_tab_for_kind("scan.infected") == "av"
    assert store.source_tab_for_kind("dns.block") == "dns"
    assert store.source_tab_for_kind("dlp.violation") == "dlp"
    assert store.source_tab_for_kind("pilot.heartbeat") == "pilot"
    assert store.source_tab_for_kind("proxy.block") == "proxy"
