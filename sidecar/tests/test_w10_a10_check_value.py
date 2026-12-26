"""W10 A10 (founder decision 10, CTO ruling W10 triage Q5): the auditor file "signature" is a check value.

The auditor file and the case ZIP returned a "soft signature": sha256(digest + a fixed lab string),
named ``signature``. It signs nothing. Both now give ``check_value`` = the SHA-256 (hex) of the file's
bytes with ``check_alg: "sha256"``; the salted hash and the ``signature`` / ``signature_alg`` fields are
gone (no alias). The auditor file's manifest gains ``format_version: 2`` (the old format had none: 1),
and so does the case ZIP's. Both READMEs carry the same line:
"Check value: the SHA-256 of this file. It is not a signature; signing with the appliance key is on
the roadmap."
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from bson import ObjectId

from sidecar.app import config, database
from sidecar.app.correlation import case_export
from sidecar.app.m3 import audit_bundle
from sidecar.app.m3 import routes as m3_routes
from sidecar.tests.test_auditor_file_polish import _FakeColl
from sidecar.tests.test_correlation_m2 import _FakeCasesColl

README_LINE = (
    "Check value: the SHA-256 of this file. It is not a signature; signing with the appliance key is on the roadmap."
)
GONE = ("signature", "signature_alg")


def _no_signature_anywhere(obj) -> None:
    text = json.dumps(obj, default=str)
    assert "amastan-lab" not in text
    assert "sha256-lab-marker" not in text
    assert "Lab signature" not in text and "lab signature" not in text


@pytest.fixture
def auditor_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _FakeColl:
    for name in (
        "investigation_cases_collection",
        "dlp_events_collection",
        "dlp_cases_collection",
        "policy_packs_collection",
        "casb_rules_collection",
        "backups_meta_collection",
        "admin_audit_collection",
        "mongo_collection",
    ):
        monkeypatch.setattr(database, name, _FakeColl([]))
    monkeypatch.setattr(database, "redis_client", None)
    bundles = _FakeColl([])
    monkeypatch.setattr(database, "audit_bundles_collection", bundles)
    monkeypatch.setattr(database, "report_artifacts_collection", None, raising=False)
    monkeypatch.setattr(config, "AUDIT_BUNDLE_DIR", str(tmp_path))
    monkeypatch.setattr(config, "FF_AUDIT_BUNDLE_ENABLED", True)
    monkeypatch.setattr(audit_bundle, "bump_bundle", lambda *_a, **_k: None)
    return bundles


@pytest.mark.asyncio
async def test_auditor_file_answer_gives_the_check_value_of_the_file(auditor_env, tmp_path: Path) -> None:
    meta = await audit_bundle.build_bundle(tenant_id="global", created_by="test")
    blob = (tmp_path / meta["filename"]).read_bytes()

    assert meta["check_value"] == hashlib.sha256(blob).hexdigest()
    assert meta["check_alg"] == "sha256"
    assert meta["format_version"] == 2
    for key in GONE:
        assert key not in meta
    _no_signature_anywhere(meta)

    stored = auditor_env.inserted[0]
    assert stored["check_value"] == meta["check_value"] and stored["check_alg"] == "sha256"
    for key in GONE:
        assert key not in stored

    with zipfile.ZipFile(BytesIO(blob)) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        readme = zf.read("README.txt").decode()
        summary = json.loads(zf.read("summary.json"))
    assert manifest["format_version"] == 2
    assert manifest["check_alg"] == "sha256"
    for key in GONE:
        assert key not in manifest
    assert README_LINE in readme
    _no_signature_anywhere({"manifest": manifest, "readme": readme, "summary": summary})


@pytest.mark.asyncio
async def test_auditor_preview_and_status_say_check_value(auditor_env) -> None:
    prev = await audit_bundle.collect_preview(tenant_id="global")
    assert prev["signer"]["check_alg"] == "sha256"
    assert "signature_alg" not in prev["signer"]
    assert prev["honesty"].startswith(README_LINE)
    _no_signature_anywhere(prev)

    status = await m3_routes.audit_bundle_status(principal=None)
    assert status["check_alg"] == "sha256"
    assert "signature_alg" not in status
    assert status["honesty"].startswith(README_LINE)
    _no_signature_anywhere(status)


@pytest.mark.asyncio
async def test_case_zip_gives_the_check_value_and_format_version_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    coll = _FakeCasesColl()
    oid = ObjectId()
    coll.docs.append({"_id": oid, "tenant_id": "global", "status": "open", "person": "alice"})
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    stored = _FakeColl([])
    monkeypatch.setattr(database, "audit_bundles_collection", stored)
    monkeypatch.setattr(config, "AUDIT_BUNDLE_DIR", str(tmp_path))

    meta = await case_export.build_case_bundle(case_id=str(oid), tenant_id="global")
    blob = (tmp_path / "cases" / meta["filename"]).read_bytes()

    assert meta["check_value"] == hashlib.sha256(blob).hexdigest()
    assert meta["check_alg"] == "sha256"
    assert meta["format_version"] == 2
    for key in GONE:
        assert key not in meta
        assert key not in stored.inserted[0]
    assert stored.inserted[0]["check_value"] == meta["check_value"]
    with zipfile.ZipFile(BytesIO(blob)) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        readme = zf.read("README.txt").decode()
        summary = json.loads(zf.read("summary.json"))
    assert manifest["format_version"] == 2
    assert manifest["check_alg"] == "sha256"
    assert README_LINE in readme
    _no_signature_anywhere({k: v for k, v in meta.items() if k != "zip_bytes"})
    _no_signature_anywhere({"manifest": manifest, "readme": readme, "honesty": summary["honesty"]})


def test_repo_scripts_read_check_value_not_signature() -> None:
    root = Path(__file__).resolve().parents[2]
    scripts = sorted((root / "scripts" / "appliance").glob("verify-*auditor*.sh"))
    assert len(scripts) == 3, [s.name for s in scripts]
    for script in scripts:
        text = script.read_text(encoding="utf-8")
        assert "signature_alg" not in text, script.name
        assert "sha256-lab-marker" not in text, script.name
        assert "Lab signature" not in text and "lab signature" not in text, script.name
    polish = (root / "scripts" / "appliance" / "verify-auditor-file-polish.sh").read_text(encoding="utf-8")
    assert 'b.get("check_alg")=="sha256"' in polish
    assert 'b.get("check_value")==b.get("sha256")' in polish
