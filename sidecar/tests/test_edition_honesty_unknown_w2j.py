"""W2-J: not_in_edition only from a clean module answer; unknown module names surface."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.modules import registry_loader
from sidecar.app.notifications import inbox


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


def _all_http_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    class Resp:
        status_code = 200
        text = "ok"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return Resp()

    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry_raw.cache_clear()
    yield
    registry_loader.load_registry_raw.cache_clear()


@pytest.mark.asyncio
async def test_module_resolution_failure_is_unknown_not_not_in_edition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_WORKER_EXTERNAL", True)
    monkeypatch.setattr(config_mod, "DLP_ENGINE_CLASSIFY", True)
    monkeypatch.setattr(config_mod, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_OPA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_MAIL_PACK", False)
    monkeypatch.setattr(config_mod, "FF_URLVET_PACK", False)
    _all_http_ok(monkeypatch)
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)

    def _boom(_mod: str) -> bool:
        raise RuntimeError("registry unreadable")

    monkeypatch.setattr(metrics_mod, "_module_in_edition", _boom)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    for cid in ("triton", "clamav", "dlp_worker", "dlp_engine"):
        assert by_id[cid]["status"] != "not_in_edition", cid
        assert by_id[cid]["status"] in {"unknown", "unhealthy"}, cid
        assert by_id[cid].get("detail") or by_id[cid].get("honesty")


@pytest.mark.asyncio
async def test_unknown_module_name_in_settings_surfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core,not-a-real-module")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_OPA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_MAIL_PACK", False)
    monkeypatch.setattr(config_mod, "FF_URLVET_PACK", False)
    _all_http_ok(monkeypatch)
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    warnings = body.get("warnings") or body.get("settings_warnings") or []
    blob = " ".join(str(w) for w in warnings) + " " + str(body)
    assert "not-a-real-module" in blob
    assert "unknown module" in blob.lower()

    fired: list[dict] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    await inbox.sync_unknown_modules()
    assert any("not-a-real-module" in str(f) for f in fired)
