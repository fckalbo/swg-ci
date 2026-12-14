"""M1 PR1: POST /scan/file + /ready independence + ClamAV fail-open honesty."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.scan import cache as scan_cache
from sidecar.app.scan import clamd as scan_clamd
from sidecar.app.scan.auth import require_scan_bearer_identity
from sidecar.app.scan.clamd import ClamdResult
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


async def _override_scan_identity(_request: Request) -> Identity:
    return Identity(tenant_id="global", user_id="tester", claims={}, roles=["classifier"])


def _enable_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_FILE_SCAN_ENABLED", True)
    monkeypatch.setattr(config, "SCAN_FAIL_MODE", "detect_only")
    monkeypatch.setattr(config, "MAX_SCAN_SIZE_MB", 50)
    monkeypatch.setattr(config, "SCAN_VERDICT_TTL_SECONDS", 300)
    monkeypatch.setattr(config, "SCAN_INFECTED_TTL_SECONDS", 3600)
    monkeypatch.setattr(config, "SCAN_INFLIGHT_TTL_SECONDS", 30)


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    _patch_lifespan(monkeypatch)
    _enable_scan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[require_scan_bearer_identity] = _override_scan_identity
    return TestClient(app_main.app)


def test_scan_file_eicar_infected(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    async def _fake_scan(payload: bytes, *, timeout: float | None = None) -> ClamdResult:
        _ = timeout
        assert EICAR in payload or payload == EICAR
        return ClamdResult(ok=True, infected=True, signature="Eicar-Test-Signature", raw="stream: Eicar-Test-Signature FOUND")

    monkeypatch.setattr(scan_clamd, "scan_bytes", _fake_scan)
    with _client(monkeypatch) as client:
        r = client.post(
            "/scan/file",
            content=EICAR,
            headers={"Content-Type": "application/octet-stream"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "infected"
    assert body["signature"] == "Eicar-Test-Signature"
    assert body["fail_open"] is False
    assert body["cached"] is False
    assert body["sha256"] == hashlib.sha256(EICAR).hexdigest()
    # The Envoy Lua decides on verdict + mode; rc17 got no mode and never blocked.
    assert body["mode"] in ("detect_only", "block")


def test_scan_file_clean_cached(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    calls = {"n": 0}

    async def _fake_scan(payload: bytes, *, timeout: float | None = None) -> ClamdResult:
        _ = timeout
        calls["n"] += 1
        return ClamdResult(ok=True, infected=False, signature=None, raw="stream: OK")

    monkeypatch.setattr(scan_clamd, "scan_bytes", _fake_scan)
    clean = b"hello-clean-bytes"
    with _client(monkeypatch) as client:
        r1 = client.post("/scan/file", content=clean, headers={"Content-Type": "application/octet-stream"})
        r2 = client.post("/scan/file", content=clean, headers={"Content-Type": "application/octet-stream"})
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["verdict"] == "clean"
    assert r1.json()["cached"] is False
    assert r2.json()["verdict"] == "clean"
    assert r2.json()["cached"] is True
    assert calls["n"] == 1


def test_scan_file_clamav_down_detect_only_fail_open(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    async def _down(payload: bytes, *, timeout: float | None = None) -> ClamdResult:
        _ = payload, timeout
        return ClamdResult(ok=False, infected=False, signature=None, raw="", unavailable=True)

    monkeypatch.setattr(scan_clamd, "scan_bytes", _down)
    with _client(monkeypatch) as client:
        r = client.post("/scan/file", content=b"x", headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "skipped"
    assert body["fail_open"] is True
    assert body["reason"] == "clamav_unavailable"
    assert body["mode"] == "detect_only"
    assert body["verdict"] != "clean"


def test_scan_file_oversize_skipped(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config, "MAX_SCAN_SIZE_MB", 0)  # 0 MiB → any byte oversize
    # 0 * 1024 * 1024 = 0, first chunk exceeds
    async def _never(*_a, **_k) -> ClamdResult:
        raise AssertionError("clamd must not be called for oversize")

    monkeypatch.setattr(scan_clamd, "scan_bytes", _never)
    with _client(monkeypatch) as client:
        # MAX_SCAN_SIZE_MB=0 means max_bytes=0; any content is oversize
        monkeypatch.setattr(config, "MAX_SCAN_SIZE_MB", 0)
        r = client.post("/scan/file", content=b"ab", headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "skipped"
    assert body["reason"] == "oversize"
    assert body["fail_open"] is True


def test_scan_ready_independent_of_clamav(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """GET /ready must not probe ClamAV (models/triton only)."""
    async def _ping_boom(*, timeout: float | None = None) -> bool:
        _ = timeout
        raise AssertionError("/ready must not call ping_clamav")

    monkeypatch.setattr(scan_clamd, "ping_clamav", _ping_boom)
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "models_ready_status", lambda: (True, "ok"))
    _patch_lifespan(monkeypatch)
    with TestClient(app_main.app) as client:
        r = client.get("/ready")
    assert r.status_code == 200
    assert r.json().get("status") == "ready"


def test_scan_disabled_flag_returns_skipped(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config, "FF_FILE_SCAN_ENABLED", False)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[require_scan_bearer_identity] = _override_scan_identity

    async def _never(*_a, **_k) -> ClamdResult:
        raise AssertionError("disabled flag must skip clamd")

    monkeypatch.setattr(scan_clamd, "scan_bytes", _never)
    with TestClient(app_main.app) as client:
        r = client.post("/scan/file", content=b"x", headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "skipped"
    assert body["reason"] == "file_scan_disabled"
    assert body["fail_open"] is True


def test_scan_inflight_coalescing(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    gate = asyncio.Event()
    calls = {"n": 0}

    async def _slow(payload: bytes, *, timeout: float | None = None) -> ClamdResult:
        _ = payload, timeout
        calls["n"] += 1
        await gate.wait()
        return ClamdResult(ok=True, infected=False, signature=None, raw="stream: OK")

    monkeypatch.setattr(scan_clamd, "scan_bytes", _slow)
    # Use real async path via ASGI — TestClient is sync; drive via cache helpers instead
    _enable_scan(monkeypatch)
    database.redis_client = FakeRedis()

    async def _run() -> None:
        payload = b"coalesce-me"
        sha = hashlib.sha256(payload).hexdigest()
        assert await scan_cache.try_begin_inflight(sha) is True
        assert await scan_cache.try_begin_inflight(sha) is False
        await scan_cache.set_cached_verdict(
            sha,
            {
                "sha256": sha,
                "verdict": "clean",
                "signature": None,
                "cached": False,
                "fail_open": False,
                "engine": "clamav",
                "reason": None,
            },
        )
        await scan_cache.end_inflight(sha)
        got = await scan_cache.wait_for_cached(sha, timeout=1.0)
        assert got is not None and got["verdict"] == "clean"

    asyncio.run(_run())


def test_scan_metrics_labels(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    from sidecar.app.scan import metrics as scan_metrics

    async def _fake_scan(payload: bytes, *, timeout: float | None = None) -> ClamdResult:
        _ = payload, timeout
        return ClamdResult(ok=True, infected=False, signature=None, raw="stream: OK")

    monkeypatch.setattr(scan_clamd, "scan_bytes", _fake_scan)
    before = scan_metrics.amastan_file_scan_total.labels(verdict="clean", cached="false", fail_open="false")._value.get()
    with _client(monkeypatch) as client:
        r = client.post("/scan/file", content=b"metrics", headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 200
    after = scan_metrics.amastan_file_scan_total.labels(verdict="clean", cached="false", fail_open="false")._value.get()
    assert after >= before + 1


def test_scan_fail_mode_default_not_block() -> None:
    """Community honesty: default SCAN_FAIL_MODE must not be block."""
    assert config.SCAN_FAIL_MODE != "block"



def test_admin_scan_status_honesty(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """GET /api/v1/admin/scan/status — auditor+ via get_admin_identity; /ready independent."""
    from sidecar.app import admin_identity

    async def _auditor() -> Identity:
        return Identity(tenant_id="global", user_id="auditor", claims={}, roles=["auditor"])

    monkeypatch.setattr(scan_clamd, "ping_clamav", AsyncMock(return_value=True))
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "models_ready_status", lambda: (True, "ok"))
    _patch_lifespan(monkeypatch)
    _enable_scan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _auditor
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/admin/scan/status")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["clamav_up"] is True
            assert body["ff_file_scan_enabled"] is True
            assert body["scan_fail_mode"] == "detect_only"
            assert body["detect_only"] is True
            # Status must not gate /ready (triton/models only).
            ready = client.get("/ready")
            assert ready.status_code == 200
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)
