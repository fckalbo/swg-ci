"""Phase A: DLP_WORKER_EXTERNAL gating and dlp-worker /ready semantics."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest


def test_should_start_inprocess_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config

    monkeypatch.setattr(config, "DLP_ENABLED", True)
    monkeypatch.setattr(config, "DLP_WORKER_EXTERNAL", True)
    monkeypatch.setattr(config, "DLP_TAP_REDIS_STREAM", True)
    assert config.should_start_inprocess_dlp_job_worker() is False
    assert config.should_start_inprocess_dlp_tap_worker() is False

    monkeypatch.setattr(config, "DLP_WORKER_EXTERNAL", False)
    assert config.should_start_inprocess_dlp_job_worker() is True
    assert config.should_start_inprocess_dlp_tap_worker() is True

    monkeypatch.setattr(config, "DLP_TAP_REDIS_STREAM", False)
    assert config.should_start_inprocess_dlp_tap_worker() is False


@pytest.mark.asyncio
async def test_ready_fails_without_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database
    from sidecar.app import dlp_worker_service as svc

    monkeypatch.setattr(database, "redis_client", None)
    resp = await svc.ready()
    assert resp.status_code == 503


@pytest.mark.asyncio
async def test_ready_fails_on_backpressure(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config, database
    from sidecar.app import dlp_worker_service as svc

    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(config, "DLP_TAP_REDIS_STREAM", True)
    monkeypatch.setattr(config, "DLP_TAP_READY_MAX_XLEN", 10)
    monkeypatch.setattr(svc, "_tap_stream_xlen", AsyncMock(return_value=11))
    resp = await svc.ready()
    assert resp.status_code == 503


@pytest.mark.asyncio
async def test_ready_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config, database
    from sidecar.app import dlp_worker_service as svc

    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(config, "DLP_TAP_REDIS_STREAM", True)
    monkeypatch.setattr(config, "DLP_TAP_READY_MAX_XLEN", 40000)
    monkeypatch.setattr(config, "DLP_TAP_STREAM_MAXLEN", 50000)
    monkeypatch.setattr(svc, "_tap_stream_xlen", AsyncMock(return_value=3))
    resp = await svc.ready()
    assert resp.status_code == 200
