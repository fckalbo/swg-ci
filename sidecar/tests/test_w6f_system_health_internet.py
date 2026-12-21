"""W6F LABA-05 (P1): Health has an "Internet / upstream" row and stops reading "all healthy" while the
appliance cannot reach the internet (Lab A S38: default route blackholed, Health "all healthy").

The row comes from the upstream probe's state (``app.upstream_probe``); the probe itself is tested in
test_w6f_upstream_probe.py. "All healthy" as Lab A's QA reads it: every row healthy, not_configured or
not_in_edition (reports/labA/bin/labA_lib.py). edge_ready stays the proxy's own readiness: a cut line
is not a proxy that is down.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

try:
    from app import config as config_mod
    from app import database as database_mod
    from app import metrics_api as metrics_mod
    from app import upstream_probe as probe
    from app.auth import Identity
except ImportError:  # pragma: no cover — laptop `PYTHONPATH=repo` layout
    from sidecar.app import config as config_mod
    from sidecar.app import database as database_mod
    from sidecar.app import metrics_api as metrics_mod
    from sidecar.app import upstream_probe as probe
    from sidecar.app.auth import Identity

ALL_HEALTHY = {"healthy", "not_configured", "not_in_edition"}


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


class _Resp:
    status_code = 200
    text = "ready"


class _FakeClient:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def get(self, *_a, **_k):
        return _Resp()


@pytest.fixture
def healthy_box(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: _FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    for name, detail in (("_system_health_probe_goblin_hop", "https"), ("_system_health_probe_host_agent", "uds")):
        monkeypatch.setattr(metrics_mod, name, AsyncMock(return_value=("healthy", 1.0, detail)))
    for ff in ("FF_FILE_SCAN_ENABLED", "FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED",
               "FF_MAIL_PACK", "FF_URLVET_PACK", "DLP_ENGINE_CLASSIFY", "DLP_WORKER_EXTERNAL"):
        monkeypatch.setattr(config_mod, ff, False)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False, raising=False)


def _state(tmp_path, monkeypatch, **rec):
    import time

    path = tmp_path / "upstream.json"
    monkeypatch.setattr(probe, "STATE_PATH", path)
    if rec:
        now = time.time()
        base = {"interval_s": 30.0, "since": now - 600, "checked_at": now - 5,
                "tcp": {"ok": True, "detail": ""}, "dns": {"ok": True, "detail": ""}}
        probe.write_state({**base, **rec}, path)
    return path


def _row(body: dict) -> dict:
    rows = [c for c in body["components"] if c.get("id") == "internet"]
    assert len(rows) == 1, [c.get("id") for c in body["components"]]
    return rows[0]


def _all_healthy(body: dict) -> bool:
    return all(c.get("status") in ALL_HEALTHY for c in body["components"])


@pytest.mark.asyncio
async def test_internet_row_green_when_reachable(healthy_box, tmp_path, monkeypatch):
    _state(tmp_path, monkeypatch, state="reachable")
    body = await metrics_mod.dashboard_system_health(_user())
    row = _row(body)
    assert row["name"] == "Internet / upstream"
    assert row["status"] == "healthy" and row["detail"] == "reachable"


@pytest.mark.asyncio
async def test_line_down_is_not_all_healthy(healthy_box, tmp_path, monkeypatch):
    _state(tmp_path, monkeypatch, state="unreachable", tcp={"ok": False, "detail": "no answer"})
    body = await metrics_mod.dashboard_system_health(_user())
    row = _row(body)
    assert row["status"] == "unhealthy"
    assert row["detail"] == "unreachable"
    assert row["since"], "Health says since when (HH:MM in the console)"
    assert _all_healthy(body) is False, "Lab A S38: Health said all healthy with the line cut"
    assert body["edge_ready"] is True, "the proxy itself is up: edge_ready is unchanged"


@pytest.mark.asyncio
async def test_dns_not_answering_is_not_all_healthy(healthy_box, tmp_path, monkeypatch):
    _state(tmp_path, monkeypatch, state="dns_down", dns={"ok": False, "detail": "SERVFAIL"})
    body = await metrics_mod.dashboard_system_health(_user())
    assert (_row(body)["status"], _row(body)["detail"]) == ("unhealthy", "dns_not_answering")
    assert _all_healthy(body) is False


@pytest.mark.asyncio
async def test_never_checked_is_not_green(healthy_box, tmp_path, monkeypatch):
    _state(tmp_path, monkeypatch)
    body = await metrics_mod.dashboard_system_health(_user())
    assert (_row(body)["status"], _row(body)["detail"]) == ("unknown", "not_checked_yet")
    assert _all_healthy(body) is False


@pytest.mark.asyncio
async def test_health_details_internet_lights_the_overview_arch(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: _FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    _state(tmp_path, monkeypatch, state="unreachable", tcp={"ok": False, "detail": "x"})
    body = await metrics_mod.dashboard_health_details(_user())
    assert body["internet"] == {"healthy": False, "message": "unreachable"}
    _state(tmp_path, monkeypatch, state="reachable")
    body = await metrics_mod.dashboard_health_details(_user())
    assert body["internet"] == {"healthy": True}


@pytest.mark.asyncio
async def test_a_broken_state_read_never_500s(healthy_box, tmp_path, monkeypatch):
    _state(tmp_path, monkeypatch, state="reachable")

    def boom(**_k):
        raise RuntimeError("disk gone")

    monkeypatch.setattr(probe, "health_row", boom)
    body = await metrics_mod.dashboard_system_health(_user())
    row = _row(body)
    assert row["status"] == "unknown"
