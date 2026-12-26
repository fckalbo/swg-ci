"""W9 Goblin hold bell (RULINGS (CTO) W9 GOBLIN HOLD DESIGN NOTE).

amastan-stack-up records a Goblin hold in config/goblin/session-bridge-hold.json (the sidecars read it
at /config/goblin, the directory they already mount). It is advice, never a control:

* ``rbi.unavailable`` carries ``cause=goblin_hold_recorded`` with the reason, since and steps ONLY when
  the RBI probe fails AND the file is a valid hold. A stale file beside a healthy probe shows nothing.
* The event id, severity and routing stay; the text says "a hold was recorded at <since>", then the
  steps, never that the hold is the cause now.
* A malformed, oversized or otherwise unusable file is ignored (today's text).
* The RBI page's status API (/admin/rbi/status) carries the same cause while the remote browser is down.
* The inbox row of the hop alert (RbiHopUnreachable) gets the same variant of its what-to-do text.
* RULING (CTO) W9 HOLD-BELL OWN_STOP (grok round 2 P3): when the hold could not stop this stack's own Goblin
  (own_stop exactly stop_failed, list_failed or project_unknown) the old Goblin may still run and the probe
  pass, so the variant shows even with a passing probe. stopped, none_running or anything else: probe rule.
* FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: a shipped box gives the customer no shell. What the bell and
  the inbox tell a customer (admin_steps) names no docker, systemctl or journalctl and no "stack"; the
  commands (support_steps) come only after the plain label "For Amastan support (support access, console
  menu 4):".
* grok review (W9 HOLD-BELL, CTO: fix in one round): a hold the start could not remove is overwritten by the
  cleared marker ``{"held":false}``, which every reader takes as no hold (``goblin_hold_state`` names it
  "cleared"); a file not owned by root (``HOLD_OWNER_UID``, 0 in production) or writable by group or other
  is unusable; the readers re-check the shell-word rule on admin_steps (a hit gives the support step); a
  C1 control character (0x80-0x9f) makes the file unusable, as in Go.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier_io
from sidecar.app.notifications import inbox
from sidecar.app.notifications import query as query_mod
from sidecar.app.notifications.catalog import EVENT_CATALOG
from sidecar.tests.test_notifications_inbox import FakeColl

ROOT = Path(__file__).resolve().parents[2]
SINCE = "2026-12-25T09:41:07Z"
STEPS = (
    "restart the appliance; the start then makes the session bridge again. "
    "If safe browsing is still off after the restart, contact Amastan support"
)
SUPPORT = (
    "stop the containers that use it (docker stop goblin-sess-7f3a), then restart the services "
    "(systemctl restart amastan-stack): the start then removes the bridge and makes it again"
)
GOOD = {
    "held": True,
    "reason": "bridge_in_use",
    "detail": "the session bridge goblin-sessions still has ICC on and other containers use it (goblin-sess-7f3a)",
    "since": SINCE,
    "release": "r1.1.0",
    "admin_steps": STEPS,
    "support_steps": SUPPORT,
    "own_stop": "stopped",
}
TODAY_SUMMARY = "Remote browser isolation is unavailable"
# RULING (CTO) W9 HOLD-BELL OWN_STOP: exactly these alarm with a passing probe (the old Goblin may still run).
ALARM_OWN_STOP = ("stop_failed", "list_failed", "project_unknown")
STOP_FAILED_TEXT = "but the old safe browser could not be stopped and may still be running"
# RULING 1: the commands only under this label; tty1 menu 4 is "Support access" (console/menu.go).
SUPPORT_LABEL = "For Amastan support (support access, console menu 4): "
_SHELL_WORDS = re.compile(r"docker|systemctl|journalctl|\bstack\b|\bpile\b", re.I)


def _customer_part(text: str) -> str:
    """The text a customer reads before the support label; asserts the commands are only after it."""
    assert text.count(SUPPORT_LABEL) == 1, f"one support label, then the commands: {text}"
    customer, support = text.split(SUPPORT_LABEL)
    assert not _SHELL_WORDS.search(customer), f"a customer step names a shell command or the stack: {customer}"
    assert support.startswith(SUPPORT), f"the support commands follow the label: {support}"
    return customer


@pytest.fixture
def hold_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from sidecar.app.rbi import goblin_hold

    path = tmp_path / "goblin" / "session-bridge-hold.json"
    path.parent.mkdir()
    monkeypatch.setattr(goblin_hold, "HOLD_FILE", str(path))
    # The test's files are the test user's; production expects root (test_the_hold_owner_is_root).
    monkeypatch.setattr(goblin_hold, "HOLD_OWNER_UID", os.getuid())
    return path


def _put(path: Path, raw: bytes, mode: int = 0o644) -> None:
    """Write the bytes as the writer leaves them: 0644 (no group or other write)."""
    path.write_bytes(raw)
    os.chmod(path, mode)


def _write(path: Path, doc: object) -> None:
    _put(path, json.dumps(doc).encode("utf-8"))


def _patch_collect(monkeypatch: pytest.MonkeyPatch, *, rbi_ok: bool) -> None:
    async def _http_ok(_client, _url: str) -> bool:
        return True

    async def _gauge(_client, _query: str):
        return None

    monkeypatch.setenv("SWG_LAYOUT", "ha")
    monkeypatch.setattr(query_mod, "_prom_gauge", _gauge)
    monkeypatch.setattr(query_mod, "_am_firing", AsyncMock(return_value=(True, [])))
    monkeypatch.setattr(query_mod, "_http_ok", _http_ok)
    monkeypatch.setattr(query_mod, "_read_banner", AsyncMock(return_value=None))
    monkeypatch.setattr(query_mod, "_read_ldap_last_test", AsyncMock(return_value=None))
    from sidecar.app import certificates as certificates_mod

    monkeypatch.setattr(certificates_mod, "_ca_path", lambda: ROOT / "does-not-exist" / "ca.crt")
    monkeypatch.setattr(classifier_io, "is_rbi_available", AsyncMock(return_value=rbi_ok))


async def _rbi_item(monkeypatch: pytest.MonkeyPatch, *, rbi_ok: bool) -> dict | None:
    _patch_collect(monkeypatch, rbi_ok=rbi_ok)
    body = await query_mod.collect_notifications()
    return {i["event_id"]: i for i in body["items"]}.get("rbi.unavailable")


# ---------- the bell (GET /admin/notifications) ----------


@pytest.mark.asyncio
async def test_a_failing_probe_and_a_recorded_hold_give_the_hold_variant(
    hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(hold_file, GOOD)
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None, "a failing probe must still give rbi.unavailable"
    entry = EVENT_CATALOG["rbi.unavailable"]
    # Same event id, severity and domain (routing) as today.
    assert (item["severity"], item["domain"], item["sources"]) == (
        entry.default_severity.value, entry.domain.value, ["rbi"]
    )
    assert item["fields"] == {
        "available": False,
        "cause": "goblin_hold_recorded",
        "reason": "bridge_in_use",
        "since": SINCE,
        "admin_steps": STEPS,
        "support_steps": SUPPORT,
        "own_stop": "stopped",
    }
    summary = item["summary"]
    assert STOP_FAILED_TEXT not in summary, summary
    assert summary.startswith(TODAY_SUMMARY), summary
    assert f"a hold was recorded at {SINCE} when the appliance started its services".lower() in summary.lower(), summary
    assert summary.index(SINCE) < summary.index(STEPS), "the steps come after the recorded hold"
    assert STEPS in _customer_part(summary)
    # Never stated as the certain cause now.
    for claim in ("because", "caused", "is held", "due to"):
        assert claim not in summary.lower(), summary


@pytest.mark.asyncio
async def test_a_healthy_probe_and_a_stale_hold_file_show_nothing(hold_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(hold_file, GOOD)
    assert await _rbi_item(monkeypatch, rbi_ok=True) is None


@pytest.mark.asyncio
async def test_a_failing_probe_without_a_hold_file_keeps_todays_text(hold_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None
    assert item["fields"] == {"available": False}
    assert item["summary"] == TODAY_SUMMARY


def _bad_files() -> list[tuple[str, bytes]]:
    good = json.dumps(GOOD).encode()
    out = [
        ("oversized", json.dumps({**GOOD, "detail": "x" * 5000}).encode()),
        ("oversized_by_padding", good + b" " * (4097 - len(good))),
        ("not_json", b"{not json"),
        ("not_utf8", b'{"held": true, "reason": "\xff"}'),
        ("a_list", json.dumps([GOOD]).encode()),
        ("held_false", json.dumps({**GOOD, "held": False}).encode()),
        ("held_string", json.dumps({**GOOD, "held": "true"}).encode()),
        ("unknown_reason", json.dumps({**GOOD, "reason": "bridge_whatever"}).encode()),
        ("missing_key", json.dumps({k: v for k, v in GOOD.items() if k != "admin_steps"}).encode()),
        ("extra_key", json.dumps({**GOOD, "control": "stop"}).encode()),
        ("since_not_utc", json.dumps({**GOOD, "since": "2026-12-25T09:41:07+01:00"}).encode()),
        ("since_not_a_date", json.dumps({**GOOD, "since": "2026-13-45T25:61:07Z"}).encode()),
        ("detail_not_a_string", json.dumps({**GOOD, "detail": 7}).encode()),
        ("steps_with_escape", json.dumps({**GOOD, "admin_steps": "run \x1b[31mthis"}).encode()),
        ("empty_steps", json.dumps({**GOOD, "admin_steps": "  "}).encode()),
        ("support_missing", json.dumps({k: v for k, v in GOOD.items() if k != "support_steps"}).encode()),
        ("support_empty", json.dumps({**GOOD, "support_steps": " "}).encode()),
        ("support_with_escape", json.dumps({**GOOD, "support_steps": "run \x1b[31mthis"}).encode()),
        ("own_stop_unknown", json.dumps({**GOOD, "own_stop": "maybe"}).encode()),
        ("own_stop_missing", json.dumps({k: v for k, v in GOOD.items() if k != "own_stop"}).encode()),
        ("own_stop_not_a_string", json.dumps({**GOOD, "own_stop": True}).encode()),
        ("duplicate_key", good[:-1] + b', "reason": "bridge_unknown"}'),
        ("nan", good[:-1] + b', "x": NaN}'),
        ("empty", b""),
        # P4: C1 control characters too (0x80-0x9f), as Go's hasControl.
        ("c1_in_detail", json.dumps({**GOOD, "detail": "x\u0085y"}).encode()),
        ("c1_in_steps", json.dumps({**GOOD, "admin_steps": "x\u009by"}).encode()),
        ("c1_in_support", json.dumps({**GOOD, "support_steps": "x\u0080y"}).encode()),
        # Not the cleared marker: held false beside anything else.
        ("held_false_with_more", json.dumps({"held": False, "reason": "bridge_in_use"}).encode()),
    ]
    return out


@pytest.mark.asyncio
@pytest.mark.parametrize("name,raw", _bad_files(), ids=[n for n, _ in _bad_files()])
async def test_an_unusable_hold_file_is_ignored(
    name: str, raw: bytes, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _put(hold_file, raw)
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None
    assert item["fields"] == {"available": False}, name
    assert item["summary"] == TODAY_SUMMARY, name


@pytest.mark.asyncio
async def test_a_symlink_or_a_directory_is_ignored(hold_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "elsewhere.json"
    _write(target, GOOD)
    os.symlink(target, hold_file)
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"] == {"available": False}
    hold_file.unlink()
    hold_file.mkdir()
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"] == {"available": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ALARM_OWN_STOP)
async def test_a_hold_whose_own_stop_failed_shows_even_with_a_passing_probe(
    own_stop: str, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """grok round 2 P3: the old, unhardened Goblin may still run, so the probe passes; the bell says so."""
    _write(hold_file, {**GOOD, "own_stop": own_stop})
    item = await _rbi_item(monkeypatch, rbi_ok=True)
    assert item is not None, f"{own_stop} with a passing probe must give rbi.unavailable"
    entry = EVENT_CATALOG["rbi.unavailable"]
    assert (item["severity"], item["domain"], item["sources"]) == (
        entry.default_severity.value, entry.domain.value, ["rbi"]
    )
    assert item["fields"] == {
        "available": True,
        "cause": "goblin_hold_recorded",
        "reason": "bridge_in_use",
        "since": SINCE,
        "admin_steps": STEPS,
        "support_steps": SUPPORT,
        "own_stop": own_stop,
    }
    summary = item["summary"]
    assert summary.startswith(f"A hold was recorded at {SINCE}, {STOP_FAILED_TEXT}."), summary
    assert summary.index(STOP_FAILED_TEXT) < summary.index(STEPS), summary
    assert STEPS in _customer_part(summary)


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ["stopped", "none_running", "maybe", "STOP_FAILED", "stop_failed "])
async def test_no_other_own_stop_alarms_with_a_passing_probe(
    own_stop: str, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RULING (CTO) W9 HOLD-BELL OWN_STOP: only the exact three values; anything else is stale with a passing probe."""
    _write(hold_file, {**GOOD, "own_stop": own_stop})
    assert await _rbi_item(monkeypatch, rbi_ok=True) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ALARM_OWN_STOP)
async def test_a_failed_own_stop_with_a_failing_probe_says_it_too(
    own_stop: str, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(hold_file, {**GOOD, "own_stop": own_stop})
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"]["available"] is False and item["fields"]["own_stop"] == own_stop
    assert STOP_FAILED_TEXT in item["summary"], item["summary"]
    _customer_part(item["summary"])


@pytest.mark.asyncio
async def test_a_hold_file_of_exactly_4_kib_is_read(hold_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    good = json.dumps(GOOD).encode()
    _put(hold_file, good + b" " * (4096 - len(good)))
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"].get("cause") == "goblin_hold_recorded"


# ---------- grok review: the cleared marker, the owner and mode, the shell words ----------

CLEARED = b'{"held":false}\n'


def test_the_hold_owner_is_root() -> None:
    """P2: production trusts only root's file (the writer, amastan-stack-up, runs as root); no switch relaxes it."""
    from sidecar.app.rbi import goblin_hold

    assert goblin_hold.HOLD_OWNER_UID == 0
    assert goblin_hold.CLEARED_MARKER == CLEARED


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ["stopped", *ALARM_OWN_STOP])
async def test_the_cleared_marker_is_no_hold(
    own_stop: str, hold_file: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """P2: a hold the start could not remove is overwritten by the marker; no reader names it, none alarms."""
    from sidecar.app.rbi import goblin_hold

    _write(hold_file, {**GOOD, "own_stop": own_stop})
    assert goblin_hold.goblin_hold_state()[0] == goblin_hold.STATE_HELD
    _put(hold_file, CLEARED)
    caplog.clear()
    assert goblin_hold.goblin_hold_state() == (goblin_hold.STATE_CLEARED, None)
    assert goblin_hold.read_goblin_hold() is None
    assert "goblin_hold_file_ignored" not in caplog.text, "the marker is not an unusable file"
    assert await _rbi_item(monkeypatch, rbi_ok=True) is None
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"] == {"available": False} and item["summary"] == TODAY_SUMMARY
    out = await _rbi_status(monkeypatch, down=False)
    assert "cause" not in out and "hold" not in out


def test_the_hold_states(hold_file: Path) -> None:
    """The public states the next PR maps: absent, cleared (= absent), unusable (today's text), held."""
    from sidecar.app.rbi import goblin_hold

    assert goblin_hold.goblin_hold_state() == (goblin_hold.STATE_ABSENT, None)
    _put(hold_file, b"{not json")
    assert goblin_hold.goblin_hold_state() == (goblin_hold.STATE_UNUSABLE, None)
    _write(hold_file, GOOD)
    state, hold = goblin_hold.goblin_hold_state()
    assert state == goblin_hold.STATE_HELD and hold is not None and hold["since"] == SINCE


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666, 0o620])
async def test_a_hold_writable_by_group_or_other_is_ignored(
    mode: int, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2: config/goblin is the sidecar uid's (lib-stack-prepare.sh); only root's 0644 file is trusted."""
    _put(hold_file, json.dumps(GOOD).encode(), mode)
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"] == {"available": False} and item["summary"] == TODAY_SUMMARY


@pytest.mark.asyncio
async def test_a_hold_not_owned_by_the_expected_owner_is_ignored(
    hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sidecar.app.rbi import goblin_hold

    _write(hold_file, {**GOOD, "own_stop": "stop_failed"})
    monkeypatch.setattr(goblin_hold, "HOLD_OWNER_UID", os.getuid() + 1)
    assert goblin_hold.goblin_hold_state()[0] == goblin_hold.STATE_UNUSABLE
    assert await _rbi_item(monkeypatch, rbi_ok=True) is None, "a planted alarm never shows"
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["summary"] == TODAY_SUMMARY


SUPPORT_STEP = "contact Amastan support; safe browsing stays off until Amastan support fixes it"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "steps",
    ["run docker ps", "systemctl restart x", "read journalctl", "restart the Stack", "restart the STACK now"],
)
async def test_a_customer_step_naming_a_shell_command_gives_the_support_step(
    steps: str, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P3: the readers re-check the writer's rule; the support steps still follow the label."""
    _write(hold_file, {**GOOD, "admin_steps": steps})
    item = await _rbi_item(monkeypatch, rbi_ok=False)
    assert item is not None and item["fields"]["admin_steps"] == SUPPORT_STEP
    assert item["fields"]["support_steps"] == SUPPORT
    assert SUPPORT_STEP in _customer_part(item["summary"])
    assert steps not in item["summary"]


# ---------- the RBI page (GET /admin/rbi/status) ----------


async def _rbi_status(monkeypatch: pytest.MonkeyPatch, *, down: bool) -> dict:
    from sidecar.app import admin_rbi
    from sidecar.app.rbi import engine as rbi_engine

    monkeypatch.setattr(admin_rbi, "require_rbi_collection", lambda: None)
    monkeypatch.setattr(admin_rbi, "count_active_sessions", AsyncMock(return_value=0))
    monkeypatch.setattr(admin_rbi, "list_rbi_images", AsyncMock(return_value=[]))
    if down:
        monkeypatch.setattr(rbi_engine, "overview", AsyncMock(side_effect=rbi_engine.RbiUnavailableError("down")))
    else:
        monkeypatch.setattr(rbi_engine, "overview", AsyncMock(return_value={"available": True, "max_sessions": 2}))
    principal = type("P", (), {"roles": ["admin"], "tenant_id": "global"})()
    return await admin_rbi.rbi_status(principal)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_the_rbi_status_carries_the_hold_while_the_remote_browser_is_down(
    hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(hold_file, GOOD)
    out = await _rbi_status(monkeypatch, down=True)
    assert (out["available"], out["error"]) == (False, "rbi_unavailable")
    assert out["cause"] == "goblin_hold_recorded"
    assert out["hold"] == {
        "reason": "bridge_in_use",
        "since": SINCE,
        "admin_steps": STEPS,
        "support_steps": SUPPORT,
        "own_stop": "stopped",
    }
    # The page's own "reason" (capacity) is not taken by the hold.
    assert "reason" not in out


@pytest.mark.asyncio
@pytest.mark.parametrize("own_stop", ALARM_OWN_STOP)
async def test_the_rbi_status_carries_a_failed_own_stop_while_up(
    own_stop: str, hold_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(hold_file, {**GOOD, "own_stop": own_stop})
    out = await _rbi_status(monkeypatch, down=False)
    assert out["available"] is True and out["cause"] == "goblin_hold_recorded"
    assert out["hold"]["own_stop"] == own_stop


@pytest.mark.asyncio
async def test_the_rbi_status_shows_no_hold_when_up_or_without_a_file(hold_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(hold_file, GOOD)
    up = await _rbi_status(monkeypatch, down=False)
    assert up["available"] is True and "cause" not in up and "hold" not in up
    hold_file.unlink()
    down = await _rbi_status(monkeypatch, down=True)
    assert down["available"] is False and "cause" not in down and "hold" not in down


# ---------- the inbox row of the hop alert ----------


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["RbiHopUnreachable", "rbi.unavailable"])
async def test_the_inbox_row_names_a_recorded_hold(name: str, hold_file: Path, coll: FakeColl) -> None:
    await inbox.upsert_firing("am:hop", source="alertmanager", name=name, severity="warning")
    plain = coll.docs["am:hop"]["what_to_do"]
    assert plain == (
        "Sites set to 'open safely' cannot open. If this does not clear, contact Amastan support (on Community, "
        "the community portal). For Amastan support (support access, console menu 4): check the Goblin hop "
        "containers (goblin-control, goblin-proxy, goblin-runner, goblin-turn) and GET /admin/rbi/status."
    )
    _write(hold_file, GOOD)
    await inbox.upsert_firing("am:hop", source="alertmanager", name=name, severity="warning")
    row = coll.docs["am:hop"]
    todo = row["what_to_do"]
    assert f"a hold was recorded at {SINCE} when the appliance started its services".lower() in todo.lower(), todo
    assert STEPS in todo and todo.index(SINCE) < todo.index(STEPS), todo
    assert STEPS in _customer_part(todo)
    for claim in ("because", "caused", "is held", "due to"):
        assert claim not in todo.lower(), todo
    assert (row["title"], row["category"], row["severity"]) == ("Remote browser unavailable", "system", "warning")
    # The file goes (the next good start removed it): the next sync shows today's text again.
    hold_file.unlink()
    await inbox.upsert_firing("am:hop", source="alertmanager", name=name, severity="warning")
    assert coll.docs["am:hop"]["what_to_do"] == plain


@pytest.mark.asyncio
async def test_the_inbox_row_says_when_the_own_stop_failed(hold_file: Path, coll: FakeColl) -> None:
    _write(hold_file, {**GOOD, "own_stop": "stop_failed"})
    await inbox.upsert_firing("am:hop", source="alertmanager", name="RbiHopUnreachable", severity="warning")
    todo = coll.docs["am:hop"]["what_to_do"]
    assert STOP_FAILED_TEXT in todo and STEPS in _customer_part(todo), todo


@pytest.mark.asyncio
async def test_other_inbox_rows_never_read_the_hold(hold_file: Path, coll: FakeColl) -> None:
    _write(hold_file, GOOD)
    await inbox.upsert_firing("am:disk", source="alertmanager", name="HostDiskSpaceLow", severity="warning")
    assert SINCE not in coll.docs["am:disk"]["what_to_do"]
