"""Admin self-test API (GET last, POST run)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config
from sidecar.app import database
from sidecar.app.auth import Identity
from sidecar.app.rbac import get_admin_identity
from sidecar.app.selftest import routes
from sidecar.tests.conftest import FakeRedis


def _client(monkeypatch: pytest.MonkeyPatch, *, role: str, audit_ok: bool = True):
    audited: list[dict] = []

    async def fake_append(coll, *, meta_coll, user_id, tenant_id, action, details):
        if not audit_ok:
            raise RuntimeError("mongo down")
        audited.append({"action": action, "user_id": user_id, "details": details})

    monkeypatch.setattr(database, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(database, "admin_audit_meta_collection", object(), raising=False)
    monkeypatch.setattr(database, "redis_client", FakeRedis(), raising=False)
    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", fake_append)

    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ops", claims={}, roles=[role]
    )
    return TestClient(app), audited


def test_get_last_auditor_reads_report(monkeypatch: pytest.MonkeyPatch) -> None:
    last = Path(config.SELFTEST_LAST_JSON)
    report = {"version": 1, "summary": {"pass": 2, "fail": 0}, "checks": []}
    last.write_text(json.dumps(report), encoding="utf-8")

    client, _ = _client(monkeypatch, role="auditor")
    r = client.get("/admin/selftest/last")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is True
    assert body["report"]["version"] == 1


def test_get_last_no_report(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="auditor")
    r = client.get("/admin/selftest/last")
    assert r.status_code == 200
    assert r.json() == {"available": False, "report": None, "reason": "no_report"}


def test_get_last_state_dir_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    missing_dir = tmp_path / "missing" / "last.json"
    monkeypatch.setattr(config, "SELFTEST_LAST_JSON", str(missing_dir))
    client, _ = _client(monkeypatch, role="auditor")
    r = client.get("/admin/selftest/last")
    assert r.json()["reason"] == "state_dir_missing"


def test_post_run_superadmin_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    req = Path(config.SELFTEST_REQUEST_PATH)
    client, audited = _client(monkeypatch, role="superadmin")
    r = client.post("/admin/selftest/run")
    assert r.status_code == 200, r.text
    assert req.is_file()
    assert audited and audited[0]["action"] == "selftest.run_request"


def test_post_run_refused_for_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="admin")
    assert client.post("/admin/selftest/run").status_code == 403


def test_post_run_refused_when_audit_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    req = Path(config.SELFTEST_REQUEST_PATH)
    client, _ = _client(monkeypatch, role="superadmin", audit_ok=False)
    r = client.post("/admin/selftest/run")
    assert r.status_code == 503
    assert not req.exists()


def test_post_run_refused_without_audit_store(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="superadmin")
    monkeypatch.setattr(database, "admin_audit_collection", None, raising=False)
    req = Path(config.SELFTEST_REQUEST_PATH)
    assert client.post("/admin/selftest/run").status_code == 503
    assert not req.exists()


def test_post_run_write_failure_audits_outcome(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client(monkeypatch, role="superadmin")

    def _boom(_path: str) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr("sidecar.app.selftest.routes.write_run_request", _boom)
    monkeypatch.setattr(
        "sidecar.app.selftest.routes.run_blocking",
        lambda fn, *args: fn(*args),
    )
    r = client.post("/admin/selftest/run")
    assert r.status_code == 503
    assert r.json()["detail"]["code"] == "REQUEST_WRITE_FAILED"
    actions = [a["action"] for a in audited]
    assert actions == ["selftest.run_request", "selftest.run_request_outcome"]
    assert audited[1]["details"]["outcome"] == "request_write_failed"
