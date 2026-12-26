"""W9 rule 7 notices, part 3 (ops-readiness r1.1.0 row 7): metrics push (remote_write) failing.

``metrics_push.push_status()`` already computes a destination's delivery state from the sending agent's
``prometheus_remote_storage_*`` (``failing`` when no newer sample left for over STALE_AFTER_S), but only the
API showed it. The leader checks open ``metrics:push_failing`` (``metrics.push_failing``, category system)
while a destination is ``failing`` and resolve it when every destination is ``ok`` or the push is off.
Cannot tell (``unknown``): the row is left as it is. A destination added less than STALE_AFTER_S ago that
has not sent its first sample yet is not failing yet. The row never names a destination or its address.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import httpx
import pytest

from sidecar.app import database as database_mod
from sidecar.app import metrics_push
from sidecar.app.notifications import dispatch, inbox, preferences, producers
from sidecar.tests.test_notifications_inbox import FakeColl
from sidecar.tests.test_w9_2_metrics_push import FakeCollection

KEY = "metrics:push_failing"
NAME = "metrics.push_failing"
URL = "https://mimir.corp.example.test/api/v1/push"
SENT = "prometheus_remote_storage_queue_highest_sent_timestamp_seconds"


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> FakeCollection:
    fake = FakeCollection()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: fake if name == "metrics_push" else None)
    return fake


def _setup(store: FakeCollection, *, enabled: bool = True, names=("corp-a",), age_s: float = 3600) -> None:
    store.docs.append({"_id": "switch", "enabled": enabled})
    for name in names:
        store.docs.append(
            {
                "kind": "destination",
                "name": name,
                "url": URL,
                "profile": "operations",
                "created_by": "root",
                "created_at": datetime.now(UTC) - timedelta(seconds=age_s),
            }
        )


def _metrics(monkeypatch: pytest.MonkeyPatch, sent_ago: dict[str, float] | Exception) -> None:
    async def read() -> str:
        if isinstance(sent_ago, Exception):
            raise sent_ago
        now = time.time()
        return "".join(
            f'{SENT}{{remote_name="{n}",url="{URL}"}} {now - ago}\n' for n, ago in sent_ago.items()
        )

    monkeypatch.setattr(metrics_push, "_read_push_metrics", read)


def _open(coll: FakeColl) -> dict | None:
    row = coll.docs.get(KEY)
    return row if row and row["state"] == inbox.OPEN else None


@pytest.mark.asyncio
async def test_a_failing_destination_opens_the_row(coll, store, monkeypatch) -> None:
    _setup(store, names=("corp-a", "corp-b"))
    _metrics(monkeypatch, {"corp-a": 5, "corp-b": metrics_push.STALE_AFTER_S + 300})
    assert await producers.sync_metrics_push_failing() == "failing"
    row = _open(coll)
    assert row is not None, "a push that stopped sending must reach the bell"
    assert row["name"] == NAME and row["category"] == "system"
    assert row["title"] == inbox.GUIDANCE[NAME][0] and row["what_to_do"] == inbox.GUIDANCE[NAME][1]
    assert "1 of 2" in row["summary"]
    for text in (row["summary"], row["what_to_do"], str(row.get("labels"))):
        assert "corp-" not in text and "mimir" not in text, "the bell never names a destination"


@pytest.mark.asyncio
async def test_ok_resolves_it(coll, store, monkeypatch) -> None:
    _setup(store)
    _metrics(monkeypatch, {"corp-a": metrics_push.STALE_AFTER_S + 300})
    await producers.sync_metrics_push_failing()
    assert _open(coll)
    _metrics(monkeypatch, {"corp-a": 5})
    assert await producers.sync_metrics_push_failing() == "ok"
    assert coll.docs[KEY]["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_push_off_resolves_it(coll, store, monkeypatch) -> None:
    _setup(store)
    _metrics(monkeypatch, {"corp-a": metrics_push.STALE_AFTER_S + 300})
    await producers.sync_metrics_push_failing()
    store.docs[0]["enabled"] = False
    assert await producers.sync_metrics_push_failing() == "ok"
    assert coll.docs[KEY]["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_unreadable_status_leaves_the_row_as_it_is(coll, store, monkeypatch) -> None:
    _setup(store)
    _metrics(monkeypatch, {"corp-a": metrics_push.STALE_AFTER_S + 300})
    await producers.sync_metrics_push_failing()
    _metrics(monkeypatch, httpx.ConnectError("no metrics-push"))
    assert await producers.sync_metrics_push_failing() is None
    assert _open(coll) is not None


@pytest.mark.asyncio
async def test_a_new_destination_before_its_first_sample_is_not_failing_yet(coll, store, monkeypatch) -> None:
    _setup(store, age_s=10)
    _metrics(monkeypatch, {})  # never sent: push_status says failing
    assert (await metrics_push.push_status())["destinations"][0]["delivery"]["state"] == "failing"
    assert await producers.sync_metrics_push_failing() == "ok"
    assert KEY not in coll.docs
    store.docs[1]["created_at"] = datetime.now(UTC) - timedelta(seconds=metrics_push.STALE_AFTER_S + 60)
    assert await producers.sync_metrics_push_failing() == "failing"
    assert _open(coll) is not None


@pytest.mark.asyncio
async def test_the_first_sample_wait_never_hides_an_unreadable_status(coll, store, monkeypatch) -> None:
    _setup(store, names=("corp-a",), age_s=3600)
    _metrics(monkeypatch, {"corp-a": metrics_push.STALE_AFTER_S + 300})
    await producers.sync_metrics_push_failing()
    store.docs[1] = {**store.docs[1], "name": "corp-new", "created_at": datetime.now(UTC)}  # replaced
    _metrics(monkeypatch, httpx.ConnectError("no metrics-push"))
    assert await producers.sync_metrics_push_failing() is None, "unknown stays unknown, new destination or not"
    assert _open(coll) is not None


@pytest.mark.asyncio
async def test_the_leader_checks_run_it(monkeypatch) -> None:
    for name in dir(inbox):
        if name.startswith("sync_") and name not in ("sync_producers", "sync_if_due", "sync_status", "sync_alertmanager"):
            monkeypatch.setattr(inbox, name, AsyncMock(return_value="complete"))
    for name in dir(producers):
        if name.startswith("sync_"):
            monkeypatch.setattr(producers, name, AsyncMock(return_value="ok"))
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    monkeypatch.setattr(inbox, "_record_checks", AsyncMock())
    producers.sync_metrics_push_failing.return_value = None
    results = await inbox.sync_producers()
    producers.sync_metrics_push_failing.assert_awaited_once()
    assert results["metrics_push"] is False, "cannot tell is a check that did not answer"
    assert inbox.CHECK_LABELS["metrics_push"]


@pytest.mark.asyncio
async def test_the_row_is_mailed_at_once_and_posted_to_chat(coll, store, monkeypatch) -> None:
    assert preferences.category_for(NAME, "warning") == "system"
    _setup(store)
    _metrics(monkeypatch, {"corp-a": metrics_push.STALE_AFTER_S + 300})
    await producers.sync_metrics_push_failing()
    item = {**{k: v for k, v in coll.docs[KEY].items() if k != "_id"}, "id": KEY}
    now = datetime.now(UTC) + timedelta(seconds=1)
    prefs = preferences.normalize({"email": "ana@example.com"})
    mails, _ = dispatch.plan("ana", prefs, {"created_at": now - timedelta(hours=1)}, [dict(item)], now, UTC)
    assert [m["idempotency_key"] for m in mails] == [f"imm:ana:{KEY}:1"]
    posts, _ = dispatch.chat_plan(None, [dict(item)], now)
    assert [p["idempotency_key"] for p in posts] == [f"chat:{KEY}:1"]
