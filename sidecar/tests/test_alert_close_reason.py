"""W3-C3 / P-l: close alert with required reason; ack stays listed; resolved shows duration/reason."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.notifications import inbox
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_notifications_inbox import FakeColl


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch):
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.mark.asyncio
async def test_close_requires_reason_and_records_it(coll):
    started = datetime.now(timezone.utc) - timedelta(hours=2)
    await inbox.upsert_firing(
        "am:disk",
        source="alertmanager",
        name="HostDiskSpaceLow",
        severity="warning",
        first_seen=started,
    )
    ok = await inbox.close("am:disk", user_id="samira", reason="Disk cleaned; monitoring again")
    assert ok is True
    row = coll.docs["am:disk"]
    assert row["state"] == inbox.RESOLVED
    assert row["close_reason"] == "Disk cleaned; monitoring again"
    assert row["closed_by"] == "samira"
    assert row.get("resolved_at") is not None


@pytest.mark.asyncio
async def test_close_rejects_blank_reason(coll):
    await inbox.upsert_firing(
        "am:disk", source="alertmanager", name="HostDiskSpaceLow", severity="warning"
    )
    with pytest.raises((ValueError, TypeError)):
        await inbox.close("am:disk", user_id="samira", reason="   ")


@pytest.mark.asyncio
async def test_acknowledged_stays_in_open_list_until_closed(coll):
    await inbox.upsert_firing(
        "am:disk", source="alertmanager", name="HostDiskSpaceLow", severity="warning"
    )
    assert await inbox.acknowledge("am:disk", user_id="samira")
    openish = await inbox.list_items(states=[inbox.OPEN, inbox.ACKED])
    ids = [i["id"] for i in openish["items"]]
    assert "am:disk" in ids
    await inbox.close("am:disk", user_id="samira", reason="Handled")
    openish2 = await inbox.list_items(states=[inbox.OPEN, inbox.ACKED])
    assert "am:disk" not in [i["id"] for i in openish2["items"]]


@pytest.mark.asyncio
async def test_resolved_shows_duration_and_reason_or_cleared(coll):
    started = datetime.now(timezone.utc) - timedelta(minutes=90)
    await inbox.upsert_firing(
        "am:manual",
        source="alertmanager",
        name="HostDiskSpaceLow",
        severity="warning",
        first_seen=started,
    )
    await inbox.close("am:manual", user_id="samira", reason="Replaced disk")
    resolved = await inbox.list_items(states=[inbox.RESOLVED])
    item = next(i for i in resolved["items"] if i["id"] == "am:manual")
    assert item["close_reason"] == "Replaced disk"
    assert item.get("duration_seconds") is not None
    assert item["duration_seconds"] >= 60 * 80

    await inbox.upsert_firing(
        "am:auto",
        source="alertmanager",
        name="HostDiskSpaceLow",
        severity="warning",
        first_seen=started,
    )
    await inbox.resolve("am:auto")  # cleared by itself
    resolved2 = await inbox.list_items(states=[inbox.RESOLVED])
    auto = next(i for i in resolved2["items"] if i["id"] == "am:auto")
    assert not (auto.get("close_reason") or "").strip()
    assert auto.get("cleared_by_itself") is True


@pytest.mark.asyncio
async def test_repeat_counter_increments_on_reopen(coll):
    await inbox.upsert_firing("am:x", source="alertmanager", name="HostDiskSpaceLow", severity="warning")
    await inbox.resolve("am:x")
    await inbox.upsert_firing("am:x", source="alertmanager", name="HostDiskSpaceLow", severity="warning")
    assert coll.docs["am:x"]["count"] == 2


@pytest.mark.asyncio
async def test_close_route_requires_reason(monkeypatch: pytest.MonkeyPatch, tmp_path, coll):
    from unittest.mock import AsyncMock, MagicMock

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    users = MagicMock()
    users.find_one = AsyncMock(
        return_value={
            "username": "samira",
            "roles": ["admin"],
            "disabled": False,
            "auth_epoch": 0,
        }
    )
    users.update_one = AsyncMock(return_value=MagicMock(modified_count=0))
    users.count_documents = AsyncMock(return_value=1)
    monkeypatch.setattr(database_mod, "admin_users_collection", users)

    async def _noop_sync(*a, **k):
        return None

    monkeypatch.setattr(inbox, "sync_if_due", _noop_sync)
    await inbox.upsert_firing(
        "am:disk", source="alertmanager", name="HostDiskSpaceLow", severity="warning"
    )

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="samira")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/notifications/inbox/am:disk/close",
            headers={"Authorization": f"Bearer {tok}"},
            json={"reason": ""},
        )
        assert r.status_code in (400, 422), r.text

        r2 = client.post(
            "/admin/notifications/inbox/am:disk/close",
            headers={"Authorization": f"Bearer {tok}"},
            json={"reason": "Cleaned up"},
        )
    assert r2.status_code == 200, r2.text
    body = r2.json()
    assert body["state"] == "resolved"
    assert coll.docs["am:disk"]["close_reason"] == "Cleaned up"
