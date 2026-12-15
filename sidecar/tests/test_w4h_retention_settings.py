"""W4-H: retention settings API — existing stores only; never claim undeleted data."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def admin_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="karim")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        yield client, headers


def test_retention_get_lists_known_stores(admin_client) -> None:
    client, headers = admin_client
    r = client.get("/admin/settings/retention", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    stores = {s["id"]: s for s in body.get("stores") or []}
    assert "activity" in stores
    assert stores["activity"]["setting"] == "TRAFFIC_RETENTION_DAYS"
    assert isinstance(stores["activity"]["days"], int)
    assert stores["activity"]["days"] >= 1
    assert "logs" in stores
    assert "evidence" in stores
    assert "backups" in stores
    # Backups have no product retention knob today — must say not configured.
    assert stores["backups"].get("configured") is False
    assert "not configured" in str(stores["backups"].get("status") or "").lower()
    honesty = str(body.get("honesty") or "").lower()
    assert "delet" in honesty or "janitor" in honesty or "ttl" in honesty


def test_retention_put_activity_days(admin_client) -> None:
    client, headers = admin_client
    r = client.put(
        "/admin/settings/retention",
        json={"activity": 45},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    stores = {s["id"]: s for s in body.get("stores") or []}
    assert stores["activity"]["days"] == 45


def test_retention_refuses_helpdesk(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["helpdesk"], sub="nadia")
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/settings/retention",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 403
