"""W2-J / F-083: HAProxy tile is HAProxy itself; Proxy (Envoy) is separate; proxy_down is its own state."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


def _patch_datastore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_OPA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_MAIL_PACK", False)
    monkeypatch.setattr(config_mod, "FF_URLVET_PACK", False)
    monkeypatch.setattr(config_mod, "DLP_ENGINE_CLASSIFY", False)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_WORKER_EXTERNAL", False)


@pytest.mark.asyncio
async def test_haproxy_tile_from_own_health_not_envoy(monkeypatch: pytest.MonkeyPatch) -> None:
    """HAProxy healthy when its own /health answers, even if Envoy is down."""

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "ok"

            r = Resp()
            u = str(url)
            if "8404" in u or u.rstrip("/").endswith(":8404") or "/haproxy-health" in u:
                r.status_code = 200
            elif "envoy-a" in u or "envoy-b" in u:
                r.status_code = 503
            else:
                r.status_code = 200
            return r

    monkeypatch.setenv("SWG_LAYOUT", "ha")
    monkeypatch.setenv("DASHBOARD_HAPROXY_HEALTH", "http://haproxy:8404/")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["haproxy"]["status"] == "healthy"
    assert by_id["haproxy"].get("detail") != "envoy_ready"
    assert by_id["envoy_a"]["status"] == "unhealthy"
    assert by_id["proxy"]["status"] == "proxy_down"
    assert body["edge_ready"] is False
    assert body.get("proxy_down") is True


@pytest.mark.asyncio
async def test_haproxy_down_is_unhealthy_even_if_envoy_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "x"

            r = Resp()
            u = str(url)
            if "8404" in u or "/haproxy-health" in u:
                r.status_code = 503
            elif "envoy" in u and "/ready" in u:
                r.status_code = 200
            else:
                r.status_code = 200
            return r

    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("DASHBOARD_HAPROXY_HEALTH", "http://haproxy:8404/")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["haproxy"]["status"] == "unhealthy"
    assert by_id["envoy_a"]["status"] == "healthy"
    assert by_id["proxy"]["status"] == "healthy"


@pytest.mark.asyncio
async def test_health_details_haproxy_not_derived_from_envoy(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "ok"

            r = Resp()
            u = str(url)
            if "8404" in u:
                r.status_code = 200
            elif "envoy" in u:
                r.status_code = 503
            else:
                r.status_code = 200
            return r

    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("DASHBOARD_HAPROXY_HEALTH", "http://haproxy:8404/")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(config_mod, "FF_DNS_BLOCKING_ENABLED", False)

    body = await metrics_mod.dashboard_health_details(_user())
    assert body["haproxy"]["healthy"] is True
    assert body["envoy-a"]["healthy"] is False
    assert body["haproxy"].get("message") != "envoy_ready"
