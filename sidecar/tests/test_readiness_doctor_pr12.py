"""PR12 Readiness Doctor — sensor matrix + facade CI lint."""

from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan

ROOT = Path(__file__).resolve().parents[2]


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


def _svc_block(text: str, name: str) -> str | None:
    m = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    if not m:
        return None
    return "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )


def test_pr12_pomerium_not_on_0_0_0_0() -> None:
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    pom = _svc_block(lab, "pomerium")
    assert pom is not None
    assert "0.0.0.0" not in pom


def test_pr12_opa_no_ports() -> None:
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    opa = _svc_block(lab, "opa")
    assert opa is not None
    assert "ports:" not in opa


def test_pr12_scan_never_xadds_dlp_tap() -> None:
    """AV scan path must not write into DLP tap stream."""
    hits: list[str] = []
    for path in (ROOT / "sidecar" / "app" / "scan").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        if re.search(r"(DLP_TAP_REDIS_STREAM|dlp_tap_stream)", code) and re.search(
            r"xadd", code, re.I
        ):
            hits.append(str(path))
    assert not hits, f"scan must not touch DLP tap: {hits}"


def test_pr12_wasm_no_direct_sensor_urls() -> None:
    """Wasm sources must not hardcode clamav/blocky/opa client endpoints."""
    wasm_root = ROOT / "my-wasm-filter" / "src"
    if not wasm_root.is_dir():
        pytest.skip("my-wasm-filter missing")
    bad = re.compile(r"clamav:3310|blocky:4000|opa:8181|http://clamav|http://blocky|http://opa\b", re.I)
    hits: list[str] = []
    for path in wasm_root.rglob("*.rs"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if bad.search(text):
            hits.append(str(path))
    assert not hits, f"wasm direct sensor URLs: {hits}"


def test_pr12_honesty_sensors_matrix(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    monkeypatch.setattr(config, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config, "FF_OPA_ENABLED", False)
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config, "FF_CORRELATOR_ENABLED", True)
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/honesty/status")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["readiness"] == "doctor_v1"
            assert "Fully secure" not in (body.get("honesty") or "")
            assert "Protected" not in (body.get("honesty") or "")
            sensors = {s["id"]: s for s in body["sensors"]}
            assert sensors["clamav"]["status"] == "not_configured"
            assert sensors["blocky"]["status"] == "not_configured"
            assert sensors["opa"]["status"] == "not_configured"
            assert sensors["pomerium"]["status"] == "not_configured"
            assert sensors["correlator"]["status"] == "ok"
            # not_configured alone must not force degraded if locks ok
            assert body["status"] in ("ok", "degraded")
            if not body["failed"] and not body["degraded_sensors"]:
                assert body["status"] == "ok"
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_pr12_degraded_when_opa_down(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    monkeypatch.setattr(config, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config, "FF_OPA_ENABLED", True)
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config, "FF_CORRELATOR_ENABLED", False)
    monkeypatch.setattr(
        "sidecar.app.m3.opa_client.ping_opa",
        AsyncMock(return_value=False),
    )
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/honesty/status")
            assert r.status_code == 200
            body = r.json()
            sensors = {s["id"]: s for s in body["sensors"]}
            assert sensors["opa"]["status"] == "degraded"
            assert "opa" in body["degraded_sensors"]
            assert body["status"] == "degraded"
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)
