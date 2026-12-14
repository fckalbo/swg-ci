"""W3-R1: F-018 Activity row on session start; F-170 loopback bypass replaced."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


@pytest.mark.asyncio
async def test_session_start_writes_activity_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-018 (label half): each session start writes one Activity row with via=rbi_session."""
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(rbi_service, "goblin_session_alive", AsyncMock(return_value=False), raising=False)
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(
            return_value={
                "rbi_session_id": "gbl_act00000000001",
                "kasm_id": "gbl_act00000000001",
                "connect_url": "https://hop.example/s/a/?t=t",
                "reused": False,
                "engine": "goblin",
                "user_key": "global:alice",
            }
        ),
    )

    rows: list[dict] = []

    async def _activity(**kwargs):
        rows.append(kwargs)

    monkeypatch.setattr(rbi_service, "write_rbi_session_activity", _activity, raising=False)

    await rbi_service.create_or_reuse_saas_rbi_session(
        url="https://target.example/",
        user_id="alice",
        tenant_id="global",
        client_ip="10.0.0.7",
        decided_by="override",
    )
    assert rows, "expected one Activity row on session start"
    row = rows[0]
    assert row.get("via") == "rbi_session"
    assert row.get("user_id") == "alice"
    assert "target.example" in str(row.get("url") or row.get("target") or "")
    assert row.get("decided_by") == "override"


def test_loopback_bypass_host_replaced_like_base(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-170: a loopback APPEAL_BYPASS_HOST is replaced with the data address, not only warned."""
    monkeypatch.setenv("SWG_DATA_IP", "10.0.0.79")
    monkeypatch.setenv("SWG_MGMT_IP", "10.0.0.78")
    monkeypatch.setenv("APPEAL_BASE_URL", "http://10.0.0.79")
    monkeypatch.setenv("APPEAL_BYPASS_HOST", "127.0.0.1")
    host = config_mod._resolve_appeal_bypass_host()
    assert host == "10.0.0.79"
    assert host not in ("127.0.0.1", "localhost")


@pytest.mark.asyncio
async def test_filtered_label_true_after_w3_r2(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-018: overview reports filtered=True once the proof-VM proven flag is set."""
    from sidecar.app import config

    monkeypatch.setattr(config, "RBI_GATEWAY_POLICY_PROVEN", True)
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: None)
    out = await rbi_engine.overview()
    assert out.get("filtered") is True
