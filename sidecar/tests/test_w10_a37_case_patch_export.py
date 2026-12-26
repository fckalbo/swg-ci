"""W10 A37 (book B-151, B-152): a case false alarm works without SOAR, and Export answers the ZIP.

- "Mark false alarm" posted to ``/cases/{id}/actions``, which needs the soar module (off in every pack):
  503. The console now uses ``PATCH /cases/{id}`` with ``{status: "false_positive", reason}``. PATCH takes
  a ``reason`` (required for ``false_positive``, at most 512 characters), stores it with the case, and
  writes one admin-trail entry (``started`` before the case is touched, ``completed`` after) for every
  status it sets. Its role gate (``admin_or_soc``) is unchanged.
- Export returned metadata and left the ZIP on disk; it now answers the ZIP itself (zip content type,
  attachment file name), whose entries are the case evidence. Still admin only.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sidecar.app import admin_audit_chain, admin_identity
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.correlation import routes as case_routes
from sidecar.app.correlation import store
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_classify_branches import _patch_lifespan
from sidecar.tests.test_correlation_m2 import _FakeCasesColl

SOURCE = "203.0.113.21"
CASE_ID = "65a1b2c3d4e5f60718293a4b"
SOC = Identity(tenant_id="global", user_id="soc-lina", claims={}, roles=["soc_analyst"])
REASON = "Known test laptop from the IT bench"


def _request() -> Request:
    return Request({"type": "http", "headers": [], "client": (SOURCE, 50123)})


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    return coll


@pytest.fixture
def cases(monkeypatch: pytest.MonkeyPatch) -> _FakeCasesColl:
    coll = _FakeCasesColl()
    coll.docs.append({"_id": ObjectId(CASE_ID), "tenant_id": "global", "status": "open", "person": "CORP\\alice"})
    monkeypatch.setattr(database_mod, "investigation_cases_collection", coll)
    # SOAR stays off: the false alarm must not depend on it.
    monkeypatch.setattr(config_mod, "FF_SOAR_INBOUND", False)
    return coll


def _spy_update(monkeypatch: pytest.MonkeyPatch, cases: _FakeCasesColl, trail: MemColl) -> list[int]:
    seen: list[int] = []
    real = cases.update_one

    async def spy(q, ops):
        seen.append(len(trail.rows))
        return await real(q, ops)

    monkeypatch.setattr(cases, "update_one", spy)
    return seen


@pytest.mark.asyncio
async def test_false_alarm_through_patch_stores_status_and_reason_with_one_trail_entry(trail, cases, monkeypatch) -> None:
    seen = _spy_update(monkeypatch, cases, trail)
    out = await case_routes.patch_investigation_case(
        case_id=CASE_ID,
        body=case_routes.CasePatchBody(status="false_positive", reason=f"  {REASON}  "),
        request=_request(),
        principal=SOC,
    )

    assert out["case"]["status"] == "false_positive"
    doc = cases.docs[0]
    assert doc["status"] == "false_positive"
    assert doc["false_alarm_reason"] == REASON
    assert doc["false_alarm_by"] == "soc-lina"
    assert seen == [1], "the started row must exist before the case is touched"
    assert [r["action"] for r in trail.rows] == ["case_status_change", "case_status_change"]
    assert [r["details"]["state"] for r in trail.rows] == ["started", "completed"]
    for row in trail.rows:
        assert row["user_id"] == "soc-lina"
        assert row["tenant_id"] == "global"
        assert row["details"]["source_ip"] == SOURCE
        assert row["details"]["case_id"] == CASE_ID
        assert row["details"]["from_status"] == "open"
        assert row["details"]["to_status"] == "false_positive"
        assert row["details"]["reason"] == REASON


@pytest.mark.asyncio
async def test_every_status_change_writes_a_trail_entry(trail, cases) -> None:
    await case_routes.patch_investigation_case(
        case_id=CASE_ID, body=case_routes.CasePatchBody(status="investigating"), request=_request(), principal=SOC
    )
    await case_routes.patch_investigation_case(
        case_id=CASE_ID, body=case_routes.CasePatchBody(status="resolved"), request=_request(), principal=SOC
    )
    started = [r["details"] for r in trail.rows if r["details"]["state"] == "started"]
    assert [(d["from_status"], d["to_status"]) for d in started] == [("open", "investigating"), ("investigating", "resolved")]
    assert len(trail.rows) == 4
    assert "reason" not in started[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [None, "", "   "])
async def test_false_alarm_without_a_reason_is_refused_and_writes_nothing(reason, trail, cases) -> None:
    with pytest.raises(HTTPException) as exc:
        await case_routes.patch_investigation_case(
            case_id=CASE_ID,
            body=case_routes.CasePatchBody(status="false_positive", reason=reason),
            request=_request(),
            principal=SOC,
        )
    assert exc.value.status_code == 422
    assert cases.docs[0]["status"] == "open"
    assert trail.rows == []


def test_reason_is_capped_at_512_characters() -> None:
    case_routes.CasePatchBody(status="false_positive", reason="r" * 512)
    with pytest.raises(ValidationError):
        case_routes.CasePatchBody(status="false_positive", reason="r" * 513)


@pytest.mark.asyncio
async def test_trail_down_leaves_the_case_unchanged(trail, cases, monkeypatch) -> None:
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", AsyncMock(side_effect=RuntimeError("trail down")))
    with pytest.raises(HTTPException) as exc:
        await case_routes.patch_investigation_case(
            case_id=CASE_ID,
            body=case_routes.CasePatchBody(status="false_positive", reason=REASON),
            request=_request(),
            principal=SOC,
        )
    assert exc.value.status_code == 503
    assert cases.docs[0]["status"] == "open"
    assert "false_alarm_reason" not in cases.docs[0]


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, trail, cases):
    monkeypatch.setattr(database_mod, "audit_bundles_collection", None)
    monkeypatch.setattr(config_mod, "AUDIT_BUNDLE_DIR", str(tmp_path))
    _patch_lifespan(monkeypatch)
    who ={"id": Identity(tenant_id="global", user_id="admin-omar", claims={}, roles=["admin"])}

    async def _who() -> Identity:
        return who["id"]

    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _who
    try:
        with TestClient(app_main.app) as c:
            yield c, who
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_false_alarm_works_with_soar_off_over_http(client) -> None:
    c, who = client
    who["id"] = SOC
    # The old path still needs SOAR and answers 503 here; the console no longer uses it.
    old = c.post(f"/api/v1/cases/{CASE_ID}/actions", json={"action": "false-alarm", "reason": REASON})
    assert old.status_code == 503, old.text
    resp = c.patch(f"/api/v1/cases/{CASE_ID}", json={"status": "false_positive", "reason": REASON})
    assert resp.status_code == 200, resp.text
    assert resp.json()["case"]["status"] == "false_positive"
    missing = c.patch(f"/api/v1/cases/{CASE_ID}", json={"status": "false_positive"})
    assert missing.status_code == 422, missing.text


def test_export_answers_the_case_zip(client, cases) -> None:
    cases.docs[0].update({"files": [{"sha256": "aabbccddeeff00112233445566778899aabbccdd"}], "hosts": ["evil.test"]})
    c, _who = client
    resp = c.post(f"/api/v1/cases/{CASE_ID}/export", json={})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/zip"
    disposition = resp.headers["content-disposition"]
    assert disposition.startswith("attachment;")
    assert f'filename="amastan-case-{CASE_ID}-' in disposition and disposition.endswith('.zip"')
    body = resp.content
    assert resp.headers["x-amastan-check-value"] == hashlib.sha256(body).hexdigest()
    assert resp.headers["x-amastan-check-alg"] == "sha256"
    with zipfile.ZipFile(BytesIO(body)) as zf:
        assert sorted(zf.namelist()) == ["README.txt", "manifest.json", "summary.json"]
        summary = json.loads(zf.read("summary.json"))
        manifest = json.loads(zf.read("manifest.json"))
    assert summary["case_id"] == CASE_ID
    assert summary["case"]["person"] == "CORP\\alice"
    assert summary["case"]["hosts"] == ["evil.test"]
    assert "aabbccddeeff00112233445566778899aabbccdd" in json.dumps(summary)
    assert manifest["format_version"] == 2
    assert manifest["check_alg"] == "sha256"


def test_export_stays_admin_only(client) -> None:
    c, who = client
    who["id"] = SOC
    resp = c.post(f"/api/v1/cases/{CASE_ID}/export", json={})
    assert resp.status_code == 403
    assert resp.json().get("detail") == "Insufficient permissions"


@pytest.mark.asyncio
async def test_build_case_bundle_keeps_metadata_and_gives_the_bytes(cases, monkeypatch, tmp_path: Path) -> None:
    from sidecar.app.correlation import case_export

    monkeypatch.setattr(database_mod, "audit_bundles_collection", None)
    monkeypatch.setattr(config_mod, "AUDIT_BUNDLE_DIR", str(tmp_path))
    meta = await case_export.build_case_bundle(case_id=CASE_ID, tenant_id="global")
    on_disk = (tmp_path / "cases" / meta["filename"]).read_bytes()
    assert meta["zip_bytes"] == on_disk
    assert meta["check_value"] == hashlib.sha256(on_disk).hexdigest() == meta["sha256"]
    assert await store.get_case(CASE_ID, tenant_id="global") is not None
