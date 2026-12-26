"""W9 rule 7 notices, part 1 (FINDING RBI-DOWN-NO-BELL, P1, RULING (P); RULING 3 (CTO)).

Before this, ``rbi.unavailable`` existed only in the read-only GET /admin/notifications view: no code
wrote an inbox row for it, so a held or stopped Goblin reached the bell only through RbiHopUnreachable,
which needs a user to try (w9-bundle-shipped-triage.md, "Correction 2").

The background sync keeps the EXISTING inbox key ``evt:rbi.unavailable`` (the key NotificationService
gives the catalog event), the same open/resolve pattern as ``alert.chat_failing``:

* open while the goblin_hop system-health probe (metrics_api._system_health_probe_goblin_hop) fails;
* open while a valid hold file records own_stop exactly stop_failed, list_failed or project_unknown;
* open while a hold file exists but cannot be read or used (RULING 3), whatever the probe says;
* resolved when none holds, and on a box without the RBI module.

The text is the hold-bell PR's: a recorded hold beside a failing probe gives its "hold was recorded at"
summary, a failed own stop its stop-failed summary, otherwise the catalog's rbi.unavailable summary.
The row is category ``system``, so the dispatcher mails it at once and posts it to chat.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import metrics_api
from sidecar.app.notifications import dispatch, inbox, preferences, producers
from sidecar.app.notifications.catalog import (
    EVENT_CATALOG,
    GOBLIN_HOLD_SUPPORT_LABEL,
    RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY,
    RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY,
)
from sidecar.tests.test_notifications_inbox import FakeColl

KEY = "evt:rbi.unavailable"
SINCE = "2026-12-25T09:41:07Z"
STEPS = "restart the appliance from the console; the start then makes the session bridge again"
# After the hold-bell merge (d78532d20, FINDING W9-HOLD-STEPS-NO-SHELL): the commands are support_steps.
SUPPORT = "stop the containers that use the session bridge, then restart the services"
HOLD = {
    "held": True,
    "reason": "bridge_in_use",
    "detail": "the session bridge still has ICC on and other containers use it",
    "since": SINCE,
    "release": "r1.1.0",
    "admin_steps": STEPS,
    "support_steps": SUPPORT,
    "own_stop": "stopped",
}
TEXT = {"since": SINCE, "admin_steps": STEPS, "support_steps": SUPPORT}
TODAY_SUMMARY = EVENT_CATALOG["rbi.unavailable"].summary_template
UNREADABLE_SUMMARY = "A safe browser hold was recorded but cannot be read."
DOWN = ("unhealthy", 3.0, "hop_unavailable")
UP = ("healthy", 2.0, "hop_images")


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
    # Since the hold-bell's 21d04d269 only root's file is trusted: the test user stands in for root, as in
    # test_w9_goblin_hold_bell.py (a test that needs another owner patches it again).
    monkeypatch.setattr(goblin_hold, "HOLD_OWNER_UID", os.getuid())
    old = os.umask(0o022)  # the writer leaves 0644; a group- or other-writable file is not trusted
    yield path
    os.umask(old)


@pytest.fixture
def probe(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """The system-health row's own probe; the RBI module is on unless a test says otherwise."""
    mock = AsyncMock(return_value=DOWN)
    monkeypatch.setattr(metrics_api, "_system_health_probe_goblin_hop", mock)
    monkeypatch.setattr(inbox, "_module_present", lambda mod: True)
    return mock


def _write(path: Path, doc: object) -> None:
    path.write_text(json.dumps(doc), encoding="utf-8")


def _open(coll: FakeColl) -> dict | None:
    row = coll.docs.get(KEY)
    return row if row and row["state"] == inbox.OPEN else None


# ---------- the four red cases of the brief ----------


@pytest.mark.asyncio
async def test_goblin_down_with_no_traffic_opens_the_row(coll, hold_file, probe) -> None:
    await producers.sync_rbi_unavailable()
    probe.assert_awaited_once()  # the same probe as the Service status goblin_hop row
    row = _open(coll)
    assert row is not None, "a stopped Goblin must reach the bell without anyone browsing"
    assert row["name"] == "rbi.unavailable" and row["source"] == "sidecar"
    assert row["summary"] == TODAY_SUMMARY
    assert row["severity"] == EVENT_CATALOG["rbi.unavailable"].default_severity.value
    assert row["title"] == inbox.GUIDANCE["rbi.unavailable"][0]
    assert row["category"] == "system"


@pytest.mark.asyncio
async def test_recovery_resolves_it(coll, hold_file, probe) -> None:
    await producers.sync_rbi_unavailable()
    assert _open(coll)
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    assert coll.docs[KEY]["state"] == inbox.RESOLVED
    probe.return_value = DOWN
    await producers.sync_rbi_unavailable()
    assert _open(coll)["count"] == 2, "a second outage reopens the same row"


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ["stop_failed", "list_failed", "project_unknown"])
async def test_a_failed_own_stop_with_a_passing_probe_stays_open(coll, hold_file, probe, own_stop) -> None:
    _write(hold_file, {**HOLD, "own_stop": own_stop})
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row is not None, "the old Goblin may still run while the probe passes"
    assert row["summary"] == RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY.format(**TEXT)


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ["stopped", "none_running"])
async def test_a_hold_that_stopped_its_own_goblin_and_a_passing_probe_give_no_row(
    coll, hold_file, probe, own_stop
) -> None:
    _write(hold_file, {**HOLD, "own_stop": own_stop})
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    assert _open(coll) is None


# ---------- the text variants ----------


@pytest.mark.asyncio
async def test_a_recorded_hold_beside_a_failing_probe_gives_the_hold_text(coll, hold_file, probe) -> None:
    _write(hold_file, HOLD)
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row["summary"] == RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY.format(**TEXT)
    assert row["what_to_do"] == inbox.GOBLIN_HOLD_TODO.format(support_label=GOBLIN_HOLD_SUPPORT_LABEL, **TEXT)


# ---------- RULING 3: a hold file that exists but cannot be used is an alarm ----------


def _unusable(path: Path, kind: str) -> None:
    if kind == "not_json":
        path.write_bytes(b"{")
    elif kind == "oversized":
        path.write_bytes(json.dumps({**HOLD, "detail": "x" * 5000}).encode())
    elif kind == "unknown_own_stop":
        _write(path, {**HOLD, "own_stop": "maybe"})
    elif kind == "symlink":
        target = path.parent / "elsewhere.json"
        _write(target, HOLD)
        os.symlink(target, path)
    elif kind == "unreadable":
        _write(path, HOLD)
        path.chmod(0)
    elif kind == "no_support_steps":  # the format before the hold-bell merge
        _write(path, {k: v for k, v in HOLD.items() if k != "support_steps"})
    else:  # pragma: no cover
        raise AssertionError(kind)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind", ["not_json", "oversized", "unknown_own_stop", "symlink", "unreadable", "no_support_steps"]
)
async def test_an_unusable_hold_file_with_a_passing_probe_opens_the_row(coll, hold_file, probe, kind) -> None:
    _unusable(hold_file, kind)
    if kind == "unreadable" and os.access(hold_file, os.R_OK):
        pytest.skip("running as root: a mode-0 file is still readable")
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row is not None, "a hold file that exists but cannot be read is never silent"
    assert row["summary"] == UNREADABLE_SUMMARY


@pytest.mark.asyncio
async def test_no_hold_file_and_a_passing_probe_give_no_row(coll, hold_file, probe) -> None:
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    assert KEY not in coll.docs


# ---------- edges ----------


@pytest.mark.asyncio
async def test_a_box_without_the_rbi_module_resolves_it(coll, hold_file, probe, monkeypatch) -> None:
    await producers.sync_rbi_unavailable()
    assert _open(coll)
    asked: list[str] = []
    monkeypatch.setattr(inbox, "_module_present", lambda mod: asked.append(mod) or False)
    await producers.sync_rbi_unavailable()
    assert asked == ["rbi"]
    assert coll.docs[KEY]["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_a_probe_that_hangs_counts_as_down(coll, hold_file, probe, monkeypatch) -> None:
    async def _hang():
        await asyncio.sleep(30)
        return UP

    monkeypatch.setattr(metrics_api, "_system_health_probe_goblin_hop", _hang)
    monkeypatch.setattr(producers, "RBI_PROBE_TIMEOUT_S", 0.05)
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row is not None and row["labels"]["probe"] == "probe_timeout"


@pytest.mark.asyncio
async def test_the_leader_checks_run_it(monkeypatch) -> None:
    for name in dir(inbox):
        if name.startswith("sync_") and name not in ("sync_producers", "sync_if_due", "sync_status", "sync_alertmanager"):
            monkeypatch.setattr(inbox, name, AsyncMock(return_value="complete"))
    for name in dir(producers):
        if name.startswith("sync_"):
            monkeypatch.setattr(producers, name, AsyncMock(return_value=0))
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    monkeypatch.setattr(inbox, "_record_checks", AsyncMock())
    results = await inbox.sync_producers()
    producers.sync_rbi_unavailable.assert_awaited_once()
    assert results["rbi_unavailable"] is True
    assert inbox.CHECK_LABELS["rbi_unavailable"]


# ---------- channel delivery: the row reaches email and chat, not only the bell ----------


@pytest.mark.asyncio
async def test_the_row_is_mailed_at_once_and_posted_to_chat(coll, hold_file, probe) -> None:
    assert preferences._NAME_CATEGORY["rbi.unavailable"] == "system"
    assert preferences.CATEGORIES["system"] == ("immediate", True)
    assert "system" in dispatch.CHAT_CATEGORIES
    await producers.sync_rbi_unavailable()
    row = coll.docs[KEY]
    item = {**{k: v for k, v in row.items() if k != "_id"}, "id": KEY}
    now = datetime.now(UTC) + timedelta(seconds=1)
    prefs = preferences.normalize({"email": "ana@example.com"})
    mails, _ = dispatch.plan("ana", prefs, {"created_at": now - timedelta(hours=1)}, [dict(item)], now, UTC)
    assert [m["idempotency_key"] for m in mails] == [f"imm:ana:{KEY}:1"]
    assert "Remote browser unavailable" in mails[0]["subject"]
    posts, _ = dispatch.chat_plan(None, [dict(item)], now)
    assert [p["idempotency_key"] for p in posts] == [f"chat:{KEY}:1"]


# ---------- the hold-bell's goblin_hold_state (merge of 8e374805e): the sync uses its answer ----------


@pytest.mark.asyncio
async def test_the_cleared_marker_and_a_passing_probe_give_no_row(coll, hold_file, probe) -> None:
    from sidecar.app.rbi import goblin_hold

    hold_file.write_bytes(goblin_hold.CLEARED_MARKER)
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    assert KEY not in coll.docs


@pytest.mark.asyncio
async def test_the_cleared_marker_and_a_failing_probe_give_the_plain_outage_text(coll, hold_file, probe) -> None:
    from sidecar.app.rbi import goblin_hold

    hold_file.write_bytes(goblin_hold.CLEARED_MARKER)
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row["summary"] == TODAY_SUMMARY  # no alarm, no hold text
    assert row["what_to_do"] == inbox.GUIDANCE["rbi.unavailable"][1]
    assert row["labels"]["hold"] == "absent", "the cleared marker counts as no file"


@pytest.mark.asyncio
async def test_a_valid_hold_is_labelled_with_the_readers_state(coll, hold_file, probe) -> None:
    from sidecar.app.rbi import goblin_hold

    _write(hold_file, HOLD)
    await producers.sync_rbi_unavailable()
    assert _open(coll)["labels"]["hold"] == goblin_hold.STATE_HELD


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["not_root_owned", "group_writable", "other_writable"])
async def test_a_hold_file_root_would_not_have_written_is_the_unreadable_alarm(
    coll, hold_file, probe, monkeypatch, kind
) -> None:
    from sidecar.app.rbi import goblin_hold

    _write(hold_file, HOLD)  # a valid hold JSON
    if kind == "not_root_owned":
        monkeypatch.setattr(goblin_hold, "HOLD_OWNER_UID", os.getuid() + 1)
    else:
        hold_file.chmod(0o664 if kind == "group_writable" else 0o646)
    probe.return_value = UP
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row is not None and row["summary"] == UNREADABLE_SUMMARY
    assert row["labels"]["hold"] == "unusable"


@pytest.mark.asyncio
async def test_a_shell_word_in_the_customer_step_is_a_hold_with_the_support_step(coll, hold_file, probe) -> None:
    from sidecar.app.rbi import goblin_hold

    _write(hold_file, {**HOLD, "admin_steps": "run docker restart goblin-control"})
    await producers.sync_rbi_unavailable()
    row = _open(coll)
    assert row["summary"] == RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY.format(
        **{**TEXT, "admin_steps": goblin_hold.SUPPORT_CUSTOMER_STEP}
    ), "the reader replaces the step; the file is not unusable"
    assert row["labels"]["hold"] == goblin_hold.STATE_HELD
