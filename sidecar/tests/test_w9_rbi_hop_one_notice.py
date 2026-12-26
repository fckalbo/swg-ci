"""W9 rule 7 notices, review P3 (DOUBLE NOTIFY): one Goblin outage, one immediate mail and one chat post.

Two rows can tell the same outage: the Alertmanager alert RbiHopUnreachable (``am:<fingerprint>``, fires on
failed RBI traffic, monitoring/prometheus/alert-rules.yml) and the sidecar's ``evt:rbi.unavailable`` (the
goblin_hop probe, no traffic needed). Both are category system, so each was mailed at once and posted to chat.

The row that opens first tells the outage; the other one does not open while it does:

* the producer does not open ``evt:rbi.unavailable`` for a failing probe while an RbiHopUnreachable row is
  not resolved (an ``evt`` row already open stays open);
* the Alertmanager sync does not open a new RbiHopUnreachable row while that ``evt`` row is open, or was
  resolved less than RBI_HOP_ALERT_TAIL ago (the alert keeps firing for its 5 m window after recovery).

Never silent (rule 7): while the Goblin is down one of the two rows is open at every tick; when Alertmanager
clears its row and the probe still fails, the producer opens ``evt`` in the same tick. The hold alarms
(a failed own stop, an unusable hold file: RULING 3) are another text and not the same outage: they open
``evt`` whatever the alert row does, and do not hold the alert back.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from sidecar.app import metrics_api
from sidecar.app.notifications import dispatch, inbox, preferences, producers
from sidecar.tests.test_notifications_inbox import FakeColl

EVT = "evt:rbi.unavailable"
AM = "am:hop1"
DOWN = ("unhealthy", 3.0, "hop_unavailable")
UP = ("healthy", 2.0, "hop_images")
ALERT = {
    "fingerprint": "hop1",
    "labels": {"alertname": "RbiHopUnreachable", "severity": "warning"},
    "annotations": {"summary": "Goblin RBI hop unreachable"},
}
HOLD = {
    "held": True,
    "reason": "bridge_in_use",
    "detail": "the session bridge still has ICC on and other containers use it",
    "since": "2026-12-25T09:41:07Z",
    "release": "r1.1.0",
    "admin_steps": "restart the appliance from the console; the start then makes the session bridge again",
    "support_steps": "stop the containers that use the session bridge, then restart the services",
    "own_stop": "stopped",
}


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.fixture
def hold_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    from sidecar.app.rbi import goblin_hold

    path = tmp_path / "goblin" / "session-bridge-hold.json"
    path.parent.mkdir()
    monkeypatch.setattr(goblin_hold, "HOLD_FILE", str(path))
    monkeypatch.setattr(goblin_hold, "HOLD_OWNER_UID", os.getuid())  # the test user stands in for root
    old = os.umask(0o022)  # the writer leaves 0644; a group- or other-writable file is not trusted
    yield path
    os.umask(old)


@pytest.fixture
def probe(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    mock = AsyncMock(return_value=DOWN)
    monkeypatch.setattr(metrics_api, "_system_health_probe_goblin_hop", mock)
    monkeypatch.setattr(inbox, "_module_present", lambda mod: True)
    return mock


@pytest.fixture(autouse=True)
def _fresh_dedupe_log(monkeypatch: pytest.MonkeyPatch) -> None:
    """The "logged once" memory starts empty in each test."""
    monkeypatch.setattr(producers, "_rbi_dedupe_failing", set(), raising=False)


class Channels:
    """dispatch.plan / chat_plan run after each tick, every planned message taken as sent (apply_mark)."""

    def __init__(self) -> None:
        start = datetime.now(UTC) - timedelta(hours=1)
        self.mail_st: dict = {"created_at": start}
        self.chat_st: dict = {"created_at": start}
        self.mails: list[str] = []
        self.opens: list[str] = []
        self.cleared: list[str] = []

    def run(self, coll: FakeColl) -> None:
        now = datetime.now(UTC) + timedelta(seconds=1)
        items = [{**{k: v for k, v in d.items() if k != "_id"}, "id": k} for k, d in coll.docs.items()]
        prefs = preferences.normalize({"email": "ana@example.com"})
        mails, self.mail_st = dispatch.plan("ana", prefs, self.mail_st, [dict(i) for i in items], now, UTC)
        for m in mails:
            dispatch.apply_mark(self.mail_st, m["mark"], now)
            self.mails.append(m["idempotency_key"])
        posts, self.chat_st = dispatch.chat_plan(self.chat_st, [dict(i) for i in items], now)
        for p in posts:
            dispatch.apply_mark(self.chat_st, p["mark"], now)
            (self.opens if p["state"] == "open" else self.cleared).append(p["idempotency_key"])


async def _alertmanager(firing: bool) -> None:
    alerts = [ALERT] if firing else []
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=alerts))
    async with httpx.AsyncClient(transport=transport) as client:
        await inbox.sync_alertmanager(client, "http://am")


async def _tick(coll: FakeColl, probe: AsyncMock, ch: Channels, *, alert: bool, goblin_up: bool) -> None:
    """One background tick on the leader: Alertmanager first, then the producers (inbox.sync_if_due), then
    the dispatcher."""
    probe.return_value = UP if goblin_up else DOWN
    await _alertmanager(alert)
    await producers.sync_rbi_unavailable()
    ch.run(coll)


def _state(coll: FakeColl, key: str) -> str | None:
    row = coll.docs.get(key)
    return None if row is None else row["state"]


def _told(coll: FakeColl) -> bool:
    return any(_state(coll, k) in (inbox.OPEN, inbox.ACKED) for k in (EVT, AM))


# ---------- both orders: one mail, one chat post ----------


@pytest.mark.asyncio
async def test_alert_first_then_probe_sends_one_mail_and_one_post(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=True)  # traffic failed before the probe saw it
    assert _state(coll, AM) == inbox.OPEN
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert _told(coll)
    assert _state(coll, EVT) is None
    await _tick(coll, probe, ch, alert=True, goblin_up=True)  # recovered; the alert's window still fires
    await _tick(coll, probe, ch, alert=False, goblin_up=True)
    assert (ch.mails, ch.opens, ch.cleared) == ([f"imm:ana:{AM}:1"], [f"chat:{AM}:1"], [f"chat-resolved:{AM}:1"])


@pytest.mark.asyncio
async def test_same_tick_alert_and_probe_send_one_mail_and_one_post(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert (ch.mails, ch.opens) == ([f"imm:ana:{AM}:1"], [f"chat:{AM}:1"])
    assert _state(coll, EVT) is None


@pytest.mark.asyncio
async def test_probe_first_then_alert_sends_one_mail_and_one_post(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=False, goblin_up=False)  # no traffic yet: only the probe sees it
    assert _state(coll, EVT) == inbox.OPEN
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert _told(coll)
    assert _state(coll, AM) is None
    await _tick(coll, probe, ch, alert=True, goblin_up=True)  # recovered; the alert's window still fires
    await _tick(coll, probe, ch, alert=True, goblin_up=True)
    await _tick(coll, probe, ch, alert=False, goblin_up=True)
    assert _state(coll, AM) is None
    assert (ch.mails, ch.opens, ch.cleared) == ([f"imm:ana:{EVT}:1"], [f"chat:{EVT}:1"], [f"chat-resolved:{EVT}:1"])


# ---------- never silent (rule 7) ----------


@pytest.mark.asyncio
async def test_alertmanager_clearing_while_the_probe_fails_opens_the_sidecar_row_in_the_same_tick(
    coll, hold_file, probe
) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.OPEN, None)
    await _tick(coll, probe, ch, alert=False, goblin_up=False)  # no traffic for 5 min: the alert ends
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.RESOLVED, inbox.OPEN)
    await _tick(coll, probe, ch, alert=False, goblin_up=False)
    assert _state(coll, EVT) == inbox.OPEN


@pytest.mark.asyncio
async def test_the_probe_passing_while_the_alert_row_stays_open_opens_nothing_new(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    await _tick(coll, probe, ch, alert=True, goblin_up=True)
    await _tick(coll, probe, ch, alert=True, goblin_up=True)
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.OPEN, None)
    assert (ch.mails, ch.opens) == ([f"imm:ana:{AM}:1"], [f"chat:{AM}:1"])


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["alert", "probe"])
async def test_one_row_is_open_at_every_tick_while_the_goblin_is_down(coll, hold_file, probe, first) -> None:
    ch = Channels()
    script = [(first == "alert", False), (True, False), (True, False), (False, False), (False, False), (True, False)]
    for alert, up in script:
        await _tick(coll, probe, ch, alert=alert, goblin_up=up)
        assert _told(coll), (alert, up, coll.docs)


@pytest.mark.asyncio
async def test_an_acknowledged_alert_row_still_tells_the_outage(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert await inbox.acknowledge(AM, user_id="ana")
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.ACKED, None)


@pytest.mark.asyncio
async def test_an_alert_after_the_tail_opens_its_own_row(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=False, goblin_up=False)
    await _tick(coll, probe, ch, alert=False, goblin_up=True)
    assert _state(coll, EVT) == inbox.RESOLVED
    coll.docs[EVT]["resolved_at"] = datetime.now(UTC) - producers.RBI_HOP_ALERT_TAIL - timedelta(seconds=1)
    await _tick(coll, probe, ch, alert=True, goblin_up=True)  # traffic fails although the probe passes
    assert _state(coll, AM) == inbox.OPEN


# ---------- the hold alarms are not the same outage ----------


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ["stop_failed", "list_failed", "project_unknown"])
@pytest.mark.parametrize("goblin_up", [True, False])
async def test_a_failed_own_stop_opens_the_sidecar_row_beside_an_open_alert(
    coll, hold_file, probe, own_stop, goblin_up
) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=goblin_up)
    hold_file.write_text(json.dumps({**HOLD, "own_stop": own_stop}), encoding="utf-8")
    await _tick(coll, probe, ch, alert=True, goblin_up=goblin_up)
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.OPEN, inbox.OPEN)
    assert coll.docs[EVT]["labels"]["own_stop"] == own_stop


@pytest.mark.asyncio
async def test_an_unusable_hold_file_opens_the_sidecar_row_beside_an_open_alert(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    hold_file.write_text("{not json", encoding="utf-8")
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.OPEN, inbox.OPEN)
    assert coll.docs[EVT]["labels"]["hold"] == "unusable"


@pytest.mark.asyncio
@pytest.mark.parametrize("alarm", ["stop_failed", "unusable"])
async def test_a_hold_alarm_row_does_not_hold_the_alert_back(coll, hold_file, probe, alarm) -> None:
    ch = Channels()
    if alarm == "unusable":
        hold_file.write_text("{not json", encoding="utf-8")
    else:
        hold_file.write_text(json.dumps({**HOLD, "own_stop": alarm}), encoding="utf-8")
    await _tick(coll, probe, ch, alert=False, goblin_up=True)
    assert _state(coll, EVT) == inbox.OPEN
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    assert _state(coll, AM) == inbox.OPEN


@pytest.mark.asyncio
async def test_the_cleared_marker_opens_nothing_beside_an_alert_row(coll, hold_file, probe) -> None:
    from sidecar.app.rbi import goblin_hold

    hold_file.write_bytes(goblin_hold.CLEARED_MARKER)  # no hold (STATE_CLEARED counts as absent)
    ch = Channels()
    await _tick(coll, probe, ch, alert=True, goblin_up=False)
    await _tick(coll, probe, ch, alert=True, goblin_up=True)
    assert (_state(coll, AM), _state(coll, EVT)) == (inbox.OPEN, None)
    assert (ch.mails, ch.opens) == ([f"imm:ana:{AM}:1"], [f"chat:{AM}:1"])


# ---------- clock step and fail open: a double is better than silence ----------


@pytest.mark.asyncio
async def test_a_resolved_at_in_the_future_does_not_hold_the_alert_back(coll, hold_file, probe) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=False, goblin_up=False)
    await _tick(coll, probe, ch, alert=False, goblin_up=True)
    assert _state(coll, EVT) == inbox.RESOLVED
    # The clock was stepped back after evt cleared: its resolved_at is now 3 h ahead.
    coll.docs[EVT]["resolved_at"] = datetime.now(UTC) + timedelta(hours=3)
    await _tick(coll, probe, ch, alert=True, goblin_up=True)  # traffic fails although the probe passes
    assert _state(coll, AM) == inbox.OPEN


@pytest.mark.asyncio
@pytest.mark.parametrize("resolved_at", [None, "yesterday", 17])
async def test_a_missing_or_garbage_resolved_at_does_not_hold_the_alert_back(
    coll, hold_file, probe, resolved_at
) -> None:
    ch = Channels()
    await _tick(coll, probe, ch, alert=False, goblin_up=False)
    await _tick(coll, probe, ch, alert=False, goblin_up=True)
    coll.docs[EVT]["resolved_at"] = resolved_at
    await _tick(coll, probe, ch, alert=True, goblin_up=True)
    assert _state(coll, AM) == inbox.OPEN


class _Broken(Exception):
    pass


@pytest.mark.asyncio
async def test_the_producer_opens_its_row_when_the_alert_lookup_fails(
    coll, hold_file, probe, monkeypatch, caplog
) -> None:
    real = coll.find_one

    async def find_one(flt, projection=None):
        if flt.get("source") == "alertmanager":  # the RbiHopUnreachable lookup (_rbi_hop_alert_tells_it)
            raise _Broken("mongo down")
        return await real(flt, projection)

    monkeypatch.setattr(coll, "find_one", find_one)
    with caplog.at_level("WARNING"):
        assert await producers.sync_rbi_unavailable() == "unavailable"
        assert await producers.sync_rbi_unavailable() == "unavailable"
    assert _state(coll, EVT) == inbox.OPEN
    assert len([r for r in caplog.records if "rbi hop dedupe" in r.getMessage()]) == 1  # logged once


@pytest.mark.asyncio
async def test_the_alert_row_opens_when_the_sidecar_row_lookup_fails(coll, hold_file, probe, monkeypatch, caplog) -> None:
    real = coll.find_one

    async def find_one(flt, projection=None):
        if flt.get("_id") == EVT:  # the evt:rbi.unavailable lookup (rbi_hop_alert_held)
            raise _Broken("mongo down")
        return await real(flt, projection)

    monkeypatch.setattr(coll, "find_one", find_one)
    with caplog.at_level("WARNING"):
        await _alertmanager(True)
        await _alertmanager(True)
    assert _state(coll, AM) == inbox.OPEN
    assert len([r for r in caplog.records if "rbi hop dedupe" in r.getMessage()]) == 1  # logged once
