"""BE-03 round 2: the File scanning status must not claim "Scanner ready" when the proxy's
download check is off at install, and must say where HTTPS downloads are not scanned.

* FF_FILE_SCAN_ENABLED off (or the filescan module off) renders the Envoy Lua with
  FF_ENABLED=false (wasm_bundle._file_scan_module_on). The admin's runtime switch then
  changes nothing, so status reports scanning off, why, and how to turn it on; the
  settings PUT refuses to switch it on.
* HTTPS downloads are scanned only through the TLS bump (SWG_TLS_INSPECTION ->
  config.TLS_INSPECTION_ENABLED). Only the Community appliance overlay turns it on; HA and
  the single-node profile have no bump, so only plain-HTTP downloads are scanned there.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.scan import clamd as scan_clamd
from sidecar.app.scan import runtime, service
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture()
def scan_env(monkeypatch: pytest.MonkeyPatch):
    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "module_enabled", lambda mod_id: True)
    monkeypatch.setattr(scan_clamd, "ping_clamav", AsyncMock(return_value=True))
    monkeypatch.setattr(config, "SCAN_FAIL_MODE", "detect_only")
    monkeypatch.setattr(config, "TLS_INSPECTION_ENABLED", True)
    database.redis_client = FakeRedis()
    runtime._cache.update(at=0.0, doc=None)
    yield monkeypatch
    runtime._cache.update(at=0.0, doc=None)


def _admin_switch(on: bool) -> None:
    asyncio.run(database.redis_client.set(runtime.KEY, json.dumps({"enabled": on, "mode": "detect_only"})))
    runtime._cache.update(at=0.0, doc=None)


def _status() -> dict:
    runtime._cache.update(at=0.0, doc=None)
    return asyncio.run(service.get_status())


def test_install_flag_off_is_reported_off_with_how_to_turn_it_on(scan_env):
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    _admin_switch(True)  # the admin switch alone must not make it look on
    body = _status()
    assert body["clamav_up"] is True
    assert body["ff_file_scan_enabled"] is False
    assert body["scanning_active"] is False
    assert body["install_flag_on"] is False
    assert body["admin_switch_on"] is True
    assert body["off_reason"] == "install_flag_off"
    assert "FF_FILE_SCAN_ENABLED=1" in body["enable_hint"]
    assert "redeploy" in body["enable_hint"]


def test_install_flag_on_and_admin_on_is_active(scan_env):
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    _admin_switch(True)
    body = _status()
    assert body["ff_file_scan_enabled"] is True
    assert body["scanning_active"] is True
    assert body["install_flag_on"] is True
    assert body["off_reason"] is None
    assert body["enable_hint"] is None


def test_admin_switch_off_says_the_switch_turns_it_on(scan_env):
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    _admin_switch(False)
    body = _status()
    assert body["ff_file_scan_enabled"] is False
    assert body["install_flag_on"] is True
    assert body["off_reason"] == "admin_switch_off"
    assert "super admin" in body["enable_hint"].lower()


def test_filescan_module_off_counts_as_install_off(scan_env):
    import sidecar.app.modules as modules_mod

    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    scan_env.setattr(modules_mod, "module_enabled", lambda mod_id: mod_id != "filescan")
    _admin_switch(True)
    body = _status()
    assert body["scanning_active"] is False
    assert body["off_reason"] == "install_flag_off"


@pytest.mark.parametrize("inspect,coverage", [(True, "http_and_inspected_https"), (False, "plain_http_only")])
def test_https_coverage_follows_tls_inspection(scan_env, inspect, coverage):
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    scan_env.setattr(config, "TLS_INSPECTION_ENABLED", inspect)
    _admin_switch(True)
    body = _status()
    assert body["https_downloads_scanned"] is inspect
    assert body["download_coverage"] == coverage


def _setup_app(monkeypatch: pytest.MonkeyPatch) -> None:
    """Patch the app lifespan once, BEFORE a test stores anything: _patch_lifespan installs a fresh
    FakeRedis as database.redis_client, and that is the Redis the app then reads and writes."""
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "models_ready_status", lambda: (True, "ok"))
    _patch_lifespan(monkeypatch)
    runtime._cache.update(at=0.0, doc=None)


def _put(monkeypatch: pytest.MonkeyPatch, payload: dict):
    from sidecar.app import admin_identity

    async def _superadmin() -> Identity:
        return Identity(tenant_id="global", user_id="sa", claims={}, roles=["superadmin"])

    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _superadmin
    try:
        with TestClient(app_main.app) as client:
            return client.put("/api/v1/admin/scan/settings", json=payload)
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_settings_refuses_switching_on_while_install_flag_off(scan_env, jwt_key_paths):
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    _setup_app(scan_env)
    r = _put(scan_env, {"enabled": True, "mode": "detect_only"})
    assert r.status_code == 409, r.text
    assert "FF_FILE_SCAN_ENABLED=1" in r.json()["detail"]
    assert asyncio.run(database.redis_client.get(runtime.KEY)) is None, "refused switch must not be stored"
    # Switching off or changing the mode stays allowed.
    ok = _put(scan_env, {"enabled": False, "mode": "block"})
    assert ok.status_code == 200, ok.text


def test_settings_switches_on_when_install_flag_on(scan_env, jwt_key_paths):
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    _setup_app(scan_env)
    r = _put(scan_env, {"enabled": True, "mode": "detect_only"})
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is True


# ---- which edition inspects HTTPS: read from the code, not assumed ----

def _compose_sets_tls_inspection(rel: str) -> bool:
    text = (REPO / rel).read_text(encoding="utf-8")
    return re.search(r"^\s*-\s*SWG_TLS_INSPECTION=", text, re.M) is not None


def test_only_the_community_overlay_turns_on_https_inspection():
    assert _compose_sets_tls_inspection("compose/community/appliance-services.yml")
    for rel in ("docker-compose.yml", "docker-compose.lab-appliance.yml"):
        assert not _compose_sets_tls_inspection(rel), f"{rel}: HA / single-node must not claim HTTPS inspection"


def test_only_envoy_standard_has_the_tls_bump():
    std = (REPO / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
    assert "- name: inspected_listener" in std and "- name: tls_bump_cluster" in std
    for name in ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml"):
        text = (REPO / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
        assert "inspected_listener" not in text and "tls_bump_cluster" not in text, name


# ---- round 3 ----

@pytest.mark.parametrize("stored_on", [False, True])
def test_refused_switch_on_leaves_the_stored_switch_unchanged(scan_env, jwt_key_paths, stored_on):
    """A 409 must not touch what is stored: byte-for-byte the same doc, whatever it held."""
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    _setup_app(scan_env)
    app_redis = database.redis_client
    stored = json.dumps({"enabled": stored_on, "mode": "block", "updated_by": "earlier", "updated_at": "2026-12-01T00:00:00+00:00"})
    asyncio.run(database.redis_client.set(runtime.KEY, stored))
    r = _put(scan_env, {"enabled": True, "mode": "detect_only"})
    assert r.status_code == 409, r.text
    assert database.redis_client is app_redis, "the app must have used the Redis this test seeded"
    assert asyncio.run(app_redis.get(runtime.KEY)) == stored
    body = _status()
    assert body["admin_switch_on"] is stored_on
    assert body["scan_fail_mode"] == "block"


def _decide(monkeypatch: pytest.MonkeyPatch) -> dict:
    from sidecar.app.scan.auth import require_scan_bearer_identity

    async def _scan_identity(_request: Request) -> Identity:
        return Identity(tenant_id="global", user_id="envoy", claims={}, roles=["classifier"])

    app_main.app.dependency_overrides[require_scan_bearer_identity] = _scan_identity
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/scan/ext_proc/decide", json={"content_type": "application/zip"})
            assert r.status_code == 200, r.text
            return r.json()
    finally:
        app_main.app.dependency_overrides.pop(require_scan_bearer_identity, None)


def test_ext_proc_decide_flag_means_the_same_as_status(scan_env, jwt_key_paths):
    """ff_file_scan_enabled has one meaning everywhere: downloads are really checked
    (admin switch AND install flag)."""
    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    _setup_app(scan_env)
    _admin_switch(True)
    off = _decide(scan_env)
    assert off["scan"] is False
    assert off["reason"] == "install_flag_off"
    assert off["ff_file_scan_enabled"] is False
    assert off["ff_file_scan_enabled"] == _status()["ff_file_scan_enabled"]

    scan_env.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    _admin_switch(True)
    on = _decide(scan_env)
    assert on["scan"] is True
    assert on["ff_file_scan_enabled"] is True
    assert on["ff_file_scan_enabled"] == _status()["ff_file_scan_enabled"]

    _admin_switch(False)
    admin_off = _decide(scan_env)
    assert admin_off["scan"] is False
    assert admin_off["reason"] == "file_scan_disabled"
    assert admin_off["ff_file_scan_enabled"] is False
