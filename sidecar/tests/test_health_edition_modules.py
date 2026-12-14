"""W2-J: health and inbox never call an absent module a Problem.

On Lite (and Community with modules off), AI / DLP / ClamAV must show
``not_in_edition``, never ``unhealthy``. Inbox ignores ClamAVDown when
filescan is not in the resolved module set.
"""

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
async def test_lite_edition_absent_modules_are_not_in_edition(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lite has no AI, DLP or ClamAV — those tiles must not read Problem."""
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", True)  # even if FF on, module absent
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

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    for cid in ("triton", "clamav", "dlp_worker", "dlp_engine"):
        assert by_id[cid]["status"] == "not_in_edition", cid
        assert by_id[cid]["status"] != "unhealthy", cid


@pytest.mark.asyncio
async def test_community_modules_off_same_honesty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Community with SWG_MODULES_ENABLED=core: AI/DLP/filescan are not Problem."""
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core")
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

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    for cid in ("triton", "clamav", "dlp_worker", "dlp_engine"):
        assert by_id[cid]["status"] == "not_in_edition", cid


@pytest.mark.asyncio
async def test_inbox_ignores_clamav_down_when_filescan_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    registry_loader.load_registry_raw.cache_clear()

    calls: list[str] = []

    async def _capture(key, **kwargs):
        calls.append(kwargs.get("name") or key)

    monkeypatch.setattr(inbox, "upsert_firing", _capture)
    monkeypatch.setattr(inbox, "resolve", AsyncMock())

    await inbox.upsert_firing_if_module(
        "am:clam",
        source="alertmanager",
        name="ClamAVDown",
        severity="warning",
        labels={"module": "filescan", "alertname": "ClamAVDown"},
    )
    assert calls == []


def test_alert_module_for_known_names() -> None:
    assert inbox.alert_module_id("ClamAVDown", {"module": "filescan"}) == "filescan"
    assert inbox.alert_module_id("HighTritonTimeoutRate", {}) == "ai-edge"
    assert inbox.alert_module_id("HostDiskSpaceCritical", {}) is None
