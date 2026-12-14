"""main.py: leader renew callback, lifespan startup failure, health/hardware."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import get_tenant_key
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_logs_api import _FakeRedis, _patch_lifespan_deps, _mint_bearer
from pathlib import Path


def test_on_background_leader_renew_task_done_cancelled() -> None:
    """Verify on background leader renew task done cancelled."""
    t = MagicMock()
    t.cancelled = MagicMock(return_value=True)
    app_main._on_background_leader_renew_task_done(t)
    t.exception.assert_not_called()


def test_on_background_leader_renew_task_done_leader_lock_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Renewal task ended with an error → demotion is scheduled (runs inside the event loop in production)."""
    scheduled = []

    def _capture(coro, name=None):
        scheduled.append(name)
        coro.close()  # not awaited in this sync test

    monkeypatch.setattr(app_main, "create_tracked_task", _capture)
    t = MagicMock()
    t.cancelled = MagicMock(return_value=False)
    t.exception = MagicMock(return_value=database_mod.LeaderLockRenewalFailed("x"))
    app_main._on_background_leader_renew_task_done(t)
    assert scheduled == ["leader_demote"]


def test_on_background_leader_renew_task_done_generic_exc(monkeypatch: pytest.MonkeyPatch) -> None:
    """Renewal task ended with an error → demotion is scheduled (runs inside the event loop in production)."""
    scheduled = []

    def _capture(coro, name=None):
        scheduled.append(name)
        coro.close()  # not awaited in this sync test

    monkeypatch.setattr(app_main, "create_tracked_task", _capture)
    t = MagicMock()
    t.cancelled = MagicMock(return_value=False)
    t.exception = MagicMock(return_value=RuntimeError("boom"))
    app_main._on_background_leader_renew_task_done(t)
    assert scheduled == ["leader_demote"]


@pytest.mark.asyncio
async def test_seed_data_if_empty_skips_when_whitelist_populated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Leader seed runs only when global whitelist SCARD is zero."""
    fake = FakeRedis()
    fake.sets[get_tenant_key("swg:whitelist", tenant_id="global")] = {"existing.example"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    await app_main.seed_data_if_empty()
    assert fake.sets[get_tenant_key("swg:whitelist", tenant_id="global")] == {"existing.example"}


@pytest.mark.asyncio
async def test_seed_data_if_empty_seeds_when_whitelist_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty whitelist is seeded once with built-in domains."""
    from sidecar.app.auth import get_tenant_key

    fake = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", fake)
    await app_main.seed_data_if_empty()
    seeded = fake.sets[get_tenant_key("swg:whitelist", tenant_id="global")]
    assert "youtube.com" in seeded
    assert "salesforce.com" in seeded
    assert len(seeded) >= len(app_main.INITIAL_WHITELIST)


def test_lifespan_startup_fails_when_init_redis_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify lifespan startup fails when init redis raises."""
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock(side_effect=RuntimeError("no redis")))
    monkeypatch.setattr(classifier_mod, "set_http_client", MagicMock())
    with pytest.raises(RuntimeError, match="no redis"):
        with TestClient(app_main.app):
            pass


def test_health_dev_mode_skips_triton(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify health dev mode skips triton."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/health", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200


def test_health_dependency_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify health dependency error."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    rds = _FakeRedis()
    rds.ping = AsyncMock(side_effect=RuntimeError("down"))
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.get("/health")
    assert r.status_code == 503


def test_hardware_metrics_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify hardware metrics ok."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.get("/hardware-metrics")
    assert r.status_code == 200
    assert "cpu_usage_percent" in r.json().get("hardware", {})


def test_hardware_metrics_psutil_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify hardware metrics psutil error."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(
        app_main,
        "collect_psutil_hardware_metrics",
        MagicMock(side_effect=RuntimeError("psutil")),
    )
    with TestClient(app_main.app) as client:
        r = client.get("/hardware-metrics")
    assert r.status_code == 500
    assert r.json().get("detail") == "Internal server error"


def _health_with_triton(monkeypatch: pytest.MonkeyPatch, get_mock) -> dict:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "module_enabled", lambda mod_id: True)
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier_mod, "http_client", MagicMock(get=get_mock))
        r = client.get("/health")
    return {"status": r.status_code, "body": r.json()}


def test_health_stays_ok_when_ai_is_down(monkeypatch: pytest.MonkeyPatch) -> None:
    """Plan WP3 / F6: the AI being down must not mark the sidecar unhealthy.

    Envoy starts only after a healthy sidecar; a 503 here took all browsing down
    with the AI, including sites the rules already allow or block.
    """
    from sidecar.app.classifier_metrics import swg_ai_available

    out = _health_with_triton(monkeypatch, AsyncMock(side_effect=RuntimeError("connection refused")))
    assert out["status"] == 200
    assert out["body"]["ai"] == "down"
    assert swg_ai_available._value.get() == 0


def test_health_reports_ai_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.classifier_metrics import swg_ai_available

    out = _health_with_triton(monkeypatch, AsyncMock(return_value=MagicMock(status_code=200)))
    assert out["status"] == 200
    assert out["body"]["ai"] == "ok"
    assert swg_ai_available._value.get() == 1


def test_health_ai_off_on_edition_without_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lite (SWG_ML_DISABLED=1) never probes the AI."""
    get_mock = AsyncMock(side_effect=AssertionError("must not probe Triton"))
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier_mod, "http_client", MagicMock(get=get_mock))
        r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["ai"] == "off"
    get_mock.assert_not_called()
