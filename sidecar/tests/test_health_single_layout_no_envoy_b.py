"""W3-C2 F-017: single-box layouts must not emit or probe envoy_b; Loki honesty uses obs_full."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.modules import registry_loader


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


def _patch_datastore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))


def _patch_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )


def _patch_optional_ffs_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_OPA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_MAIL_PACK", False)
    monkeypatch.setattr(config_mod, "FF_URLVET_PACK", False)
    monkeypatch.setattr(config_mod, "DLP_ENGINE_CLASSIFY", False)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_WORKER_EXTERNAL", False)


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry_raw.cache_clear()
    yield
    registry_loader.load_registry_raw.cache_clear()


@pytest.mark.asyncio
async def test_lite_layout_omits_envoy_b_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """Quiet: single layout healthy → no envoy_b component at all."""

    class Resp:
        status_code = 200
        text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            assert "envoy-b" not in str(url), url
            return Resp()

    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert "envoy_b" not in by_id
    assert by_id["envoy_a"]["status"] == "healthy"
    assert by_id["haproxy"]["status"] == "healthy"
    assert by_id["loki"]["status"] == "not_in_edition"


@pytest.mark.asyncio
async def test_obs_full_loki_down_is_unhealthy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Firing: obs_full on and Loki down → red unhealthy, not not_configured."""

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "ready"

            r = Resp()
            if "loki" in str(url):
                r.status_code = 503
                r.text = "down"
            else:
                r.status_code = 200
            return r

    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core,obs_full")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_loki", AsyncMock(return_value=("unhealthy", 12.0))
    )
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert "envoy_b" not in by_id
    assert by_id["loki"]["status"] == "unhealthy"
