"""W11 M6: the edge:build_skipped bell notice (RULINGS (CTO) W11 M6 (2), FINDING W11-SCOPED-BUILD-SKIPPED-NOT-SHOWN, P2).

When the scoped-host set cannot be read (``ScopedSetUnreadable``) or carried (``ScopedSetInvalid``), every edge build
of the tenant is skipped and the previous bundle stays live (s05's contract, ``test_w11_s05_scoped_set.py``: the live
``current.json`` does not move). The builder records why beside it (``scoped_skip``: a reason code, the rule revision
or null, since when; never a host); a good build removes it. The inbox check ``sync_edge_build_skipped`` raises
``edge:build_skipped`` from it, once per tenant and rule revision, resolves it after a good build or with edge policy
off, and changes nothing when it cannot tell. RULING (CTO) EDGE NOTICE CATEGORY: both edge notices are system notices.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy import scoped_set as ss
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.identity import rules as identity_rules
from sidecar.app.notifications import dispatch, inbox, preferences, producers
from sidecar.tests.test_notifications_inbox import FakeColl
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis
from sidecar.tests.test_w11_s05_scoped_set import PROVIDER, _current, _inner, _provide

KEY = "edge:build_skipped"
NAME = "edge.build_skipped"
TITLE = "Gateway policy updates are paused"
WHAT_TO_DO = (
    "Amastan could not build the gateways' policy: a person or group rule cannot be sent to them, or the rule store "
    "could not be read. The gateways keep the last policy they had, so changes made since then, new blocks included, "
    "do not reach them until this is fixed. Open Protect web › Rules and check the newest person or group rules, "
    "especially category rules. If they look right, check the database on System › Service status."
)
HOST = "secret-host.example"  # host text a refusal names; it is never in the record or the row
UNREADABLE = ss.ScopedSetUnreadable(f"identity rules unreadable: {HOST}")
INVALID = ss.ScopedSetInvalid(f"scoped host not representable at the edge: {HOST!r}")
# Refused by the serialiser, not the provider: the same skip.
INVALID_SET = ss.ScopedSet(exact_hosts=frozenset({f"*.{HOST}"}), rev=1)


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """s05's builder set-up (``test_w11_s05_scoped_set.env``), a published scoped set, and the inbox on a fake."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 64)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 3)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", {"example.org"})
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    # The expiry waiter is not under test here (and would outlive the test loop).
    monkeypatch.setattr(sb, "arm_edge_expiry_rebuild", lambda tenant_id="global": None)
    redis = OverrideAwareRedis(allow={"allowed.test"}, block={"blocked.test"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    coll = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: coll)
    return redis, tmp_path, coll


def _rev(monkeypatch: pytest.MonkeyPatch, rev) -> AsyncMock:
    """The rule counter the builder reads after a skip: an int, None (its store cannot be read) or an exception."""
    if rev is None:
        mock = AsyncMock(side_effect=identity_rules.IdentityRulesUnreadable("identity_rules_rev store down (test)"))
    elif isinstance(rev, BaseException):
        mock = AsyncMock(side_effect=rev)
    else:
        mock = AsyncMock(return_value=rev)
    monkeypatch.setattr(identity_rules, "read_rules_rev", mock)
    return mock


async def _good(monkeypatch: pytest.MonkeyPatch, provider=PROVIDER) -> dict:
    _provide(monkeypatch, provider)
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped") or out.get("reason") == "content_unchanged", out
    return out


async def _skip(monkeypatch: pytest.MonkeyPatch, failure, rev) -> dict:
    _rev(monkeypatch, rev)
    _provide(monkeypatch, failure)
    out = await sb.build_edge_policy_snapshot("global")
    # The build's answer is s05's, whatever is recorded beside it.
    assert out.get("skipped") is True and out.get("reason") == "scoped_set_unreadable", out
    return out


def _record() -> dict | None:
    readable, record = sb.read_scoped_skip("global")
    assert readable is True
    return record


def _row(coll: FakeColl) -> dict:
    return copy.deepcopy(coll.docs[KEY])


def _no_host(*things) -> None:
    for thing in things:
        assert HOST not in json.dumps(thing, default=str), thing


# ---------------------------------------------------------------------------------------------------------
# The builder: the record beside the live snapshot


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure, rev, reason",
    [
        (UNREADABLE, None, "scoped_set_unreadable"),
        (UNREADABLE, 9, "scoped_set_unreadable"),
        (INVALID, 12, "scoped_set_invalid"),
        (INVALID_SET, 12, "scoped_set_invalid"),
    ],
    ids=["unreadable-no-rev", "unreadable", "invalid", "invalid-serialiser"],
)
async def test_a_skip_records_its_reason_and_rev_and_never_the_host(env, monkeypatch, failure, rev, reason) -> None:
    _redis, policy_dir, _coll = env
    assert sb.read_scoped_skip("global") == (True, None)
    good = await _good(monkeypatch)
    assert _record() is None
    before, before_inner = _current(policy_dir), _inner(policy_dir)
    t0 = datetime.now(UTC)
    out = await _skip(monkeypatch, failure, rev)
    assert out["previous_version"] == good["version"]
    record = _record()
    assert set(record) == {"reason", "rev", "since"}
    assert (record["reason"], record["rev"]) == (reason, rev)
    since = datetime.fromisoformat(record["since"])
    assert since.tzinfo is not None and t0 - timedelta(seconds=1) <= since <= datetime.now(UTC)
    _no_host(record)
    # s05's contract holds: nothing live moved, and the record is not in the live manifest.
    assert _current(policy_dir) == before and _inner(policy_dir) == before_inner
    assert "scoped_skip" not in _current(policy_dir)


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["published", "content_unchanged"])
async def test_a_good_build_removes_the_record(env, monkeypatch, how) -> None:
    redis, policy_dir, _coll = env
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    assert _record()["reason"] == "scoped_set_invalid"
    if how == "published":
        redis.sets["allow"].add("new-allow.test")
    out = await _good(monkeypatch)
    assert (out.get("reason") == "content_unchanged") is (how == "content_unchanged"), out
    assert _record() is None
    assert "scoped_skip" not in _current(policy_dir)  # the heartbeat copies the live manifest, never the record


@pytest.mark.asyncio
async def test_a_first_build_that_is_skipped_is_recorded_without_a_snapshot(env, monkeypatch) -> None:
    _redis, policy_dir, _coll = env
    await _skip(monkeypatch, INVALID, 4)
    assert not (policy_dir / "current.json").is_file()  # s05: a skip without a snapshot publishes nothing
    assert not (policy_dir / "wasm_plugin_config.json").is_file()
    assert (_record()["reason"], _record()["rev"]) == ("scoped_set_invalid", 4)


@pytest.mark.asyncio
async def test_the_record_moves_only_with_its_reason_or_rev_and_keeps_since(env, monkeypatch) -> None:
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    first = _record()
    await _skip(monkeypatch, INVALID, 12)
    assert _record() == first  # the same rev: not rewritten
    await _skip(monkeypatch, INVALID, 13)
    assert (_record()["rev"], _record()["since"]) == (13, first["since"])  # still paused since the first skip
    await _skip(monkeypatch, UNREADABLE, None)
    assert (_record()["reason"], _record()["rev"], _record()["since"]) == ("scoped_set_unreadable", None, first["since"])
    await _good(monkeypatch)
    assert _record() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["record_write", "rev_read"])
async def test_a_failing_status_write_does_not_change_the_build(env, monkeypatch, caplog, fault) -> None:
    _redis, policy_dir, _coll = env
    good = await _good(monkeypatch)
    before, before_inner = _current(policy_dir), _inner(policy_dir)
    counter = sb.swg_edge_scoped_set_unreadable_total._value.get()
    if fault == "record_write":
        _rev(monkeypatch, 12)

        def refuse(path, payload):
            raise OSError(28, "No space left on device (test)")

        monkeypatch.setattr(sb, "_write_json_atomic", refuse)
    else:
        _rev(monkeypatch, RuntimeError("rev reader bug (test)"))
    _provide(monkeypatch, INVALID)
    with caplog.at_level("WARNING"):
        out = await sb.build_edge_policy_snapshot("global")
    # Exactly the answer the build gave before the record existed.
    assert out == {
        "skipped": True,
        "reason": "scoped_set_unreadable",
        "previous_version": good["version"],
        "error": str(INVALID)[:200],
    }
    assert sb.swg_edge_scoped_set_unreadable_total._value.get() == counter + 1
    assert _current(policy_dir) == before and _inner(policy_dir) == before_inner
    if fault == "record_write":
        assert "could not record why the edge build was skipped" in caplog.text.lower()
        assert _record() is None
    else:
        assert "could not read the rule revision for the skipped edge build" in caplog.text.lower()
        assert (_record()["reason"], _record()["rev"]) == ("scoped_set_invalid", None)


@pytest.mark.asyncio
async def test_a_record_that_cannot_be_removed_does_not_change_a_good_build(env, monkeypatch, caplog) -> None:
    redis, policy_dir, coll = env
    await _good(monkeypatch)
    (policy_dir / sb.SCOPED_SKIP_FILE).mkdir()  # the record path refuses an unlink and a read
    redis.sets["allow"].add("new-allow.test")
    with caplog.at_level("WARNING"):
        out = await _good(monkeypatch)
    assert not out.get("skipped"), out
    assert _current(policy_dir)["version"] == out["version"]
    assert "could not remove the edge build skip record" in caplog.text.lower()
    # The check cannot tell: it changes nothing.
    assert sb.read_scoped_skip("global") == (False, None)
    assert await inbox.sync_edge_build_skipped() == "unknown"
    assert coll.docs == {}


# ---------------------------------------------------------------------------------------------------------
# The inbox check: skipped, ok, off, unknown


@pytest.mark.asyncio
async def test_skipped_opens_a_warning_row_that_says_what_to_do(env, monkeypatch) -> None:
    _redis, _dir, coll = env
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    assert inbox.EDGE_BUILD_SKIPPED_KEY == KEY and set(coll.docs) == {KEY}
    row = _row(coll)
    assert (row["state"], row["name"], row["source"], row["severity"], row["count"]) == (
        "open", NAME, "edge_policy", "warning", 1,
    )
    assert (row["title"], row["what_to_do"]) == (TITLE, WHAT_TO_DO)
    assert row["labels"] == {"reason": "scoped_set_invalid", "rev": "12"}
    assert "scoped_set_invalid" in row["summary"] and "12" in row["summary"]
    assert row["category"] == preferences.category_for(NAME, "warning")
    # No new row fields: the fields upsert_firing writes for any other check.
    await inbox.upsert_firing("other:key", source="settings", name="settings.unknown_module", severity="warning",
                              summary="x", labels={"modules": "x"})
    assert set(row) == set(coll.docs["other:key"])


@pytest.mark.asyncio
async def test_the_rev_unknown_is_said_as_such(env, monkeypatch) -> None:
    _redis, _dir, coll = env
    await _good(monkeypatch)
    await _skip(monkeypatch, UNREADABLE, None)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    row = _row(coll)
    assert row["labels"] == {"reason": "scoped_set_unreadable", "rev": "unknown"}
    assert "scoped_set_unreadable" in row["summary"] and "unknown" in row["summary"]
    assert "None" not in row["summary"]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure, rev", [(UNREADABLE, 9), (INVALID, 12), (INVALID_SET, 12)],
                         ids=["unreadable", "invalid", "invalid-serialiser"])
async def test_the_summary_names_no_host(env, monkeypatch, failure, rev) -> None:
    _redis, _dir, coll = env
    await _good(monkeypatch)
    out = await _skip(monkeypatch, failure, rev)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    row = _row(coll)
    _no_host(row["summary"], row["title"], row["what_to_do"], row["labels"], row)
    assert HOST in out["error"]  # the build's own answer (and log) are as before


def _chat_posts(coll: FakeColl, state: dict | None, now: datetime) -> tuple[int, dict]:
    """How many chat posts dispatch would send for the edge row now (``dispatch.chat_plan``, marks applied)."""
    items = [{**copy.deepcopy(d), "id": d["_id"]} for d in coll.docs.values() if d["_id"] == KEY]
    posts, st = dispatch.chat_plan(state, items, now)
    for p in posts:
        dispatch.apply_mark(st, p["mark"], now)
    return len(posts), st


@pytest.mark.asyncio
async def test_it_is_raised_once_per_tenant_and_rev(env, monkeypatch) -> None:
    _redis, _dir, coll = env
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    first = _row(coll)
    posts, st = _chat_posts(coll, None, datetime.now(UTC))
    assert posts == 1  # raised: one notice
    # Two more syncs and another skipped build at the same rev: one row, one firing, no new notice.
    assert await inbox.sync_edge_build_skipped() == "skipped"
    await _skip(monkeypatch, INVALID, 12)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    again = _row(coll)
    assert set(coll.docs) == {KEY}
    assert (again["count"], again["state"], again["opened_at"], again["first_seen"]) == (
        1, "open", first["opened_at"], first["first_seen"],
    )
    assert (again["summary"], again["labels"]) == (first["summary"], first["labels"])
    posts, st = _chat_posts(coll, st, datetime.now(UTC) + timedelta(hours=1))
    assert posts == 0
    # A new rev updates the row: its summary and labels, not its occurrence (an acknowledgement stays).
    assert await inbox.acknowledge(KEY, user_id="ana")
    await _skip(monkeypatch, INVALID, 13)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    moved = _row(coll)
    assert moved["labels"] == {"reason": "scoped_set_invalid", "rev": "13"} and "13" in moved["summary"]
    assert (moved["count"], moved["state"], moved["opened_at"]) == (1, "acknowledged", first["opened_at"])
    posts, st = _chat_posts(coll, st, datetime.now(UTC) + timedelta(hours=2))
    assert posts == 0


@pytest.mark.asyncio
async def test_ok_resolves_the_row_after_a_good_build(env, monkeypatch) -> None:
    redis, _dir, coll = env
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    redis.sets["allow"].add("new-allow.test")
    await _good(monkeypatch)
    assert await inbox.sync_edge_build_skipped() == "ok"
    row = _row(coll)
    assert row["state"] == "resolved" and "resolved_at" in row and "close_reason" not in row
    assert await inbox.sync_edge_build_skipped() == "ok"
    # A later pause is a new occurrence.
    await _skip(monkeypatch, INVALID, 14)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    assert (_row(coll)["state"], _row(coll)["count"]) == ("open", 2)


@pytest.mark.asyncio
async def test_ok_with_no_row_writes_nothing(env, monkeypatch) -> None:
    _redis, _dir, coll = env
    await _good(monkeypatch)
    assert await inbox.sync_edge_build_skipped() == "ok"
    assert coll.docs == {}


@pytest.mark.asyncio
async def test_edge_policy_off_resolves_the_row(env, monkeypatch) -> None:
    _redis, _dir, coll = env
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)
    assert await inbox.sync_edge_build_skipped() == "off"
    assert _row(coll)["state"] == "resolved"


@pytest.mark.asyncio
async def test_a_first_build_skip_is_raised(env, monkeypatch) -> None:
    _redis, _dir, coll = env
    await _skip(monkeypatch, INVALID, 4)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    assert _row(coll)["labels"] == {"reason": "scoped_set_invalid", "rev": "4"}


@pytest.mark.asyncio
@pytest.mark.parametrize("cannot_tell", ["no_snapshot", "unreadable_record", "bad_record"])
async def test_unknown_leaves_the_row_untouched(env, monkeypatch, tmp_path, cannot_tell) -> None:
    _redis, policy_dir, coll = env
    # No snapshot and no record: not known, no row is written.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "nothing"))
    assert await inbox.sync_edge_build_skipped() == "unknown"
    assert coll.docs == {}
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(policy_dir))
    await _good(monkeypatch)
    await _skip(monkeypatch, INVALID, 12)
    assert await inbox.sync_edge_build_skipped() == "skipped"
    assert await inbox.acknowledge(KEY, user_id="ana")
    before = _row(coll)
    record_path = policy_dir / sb.SCOPED_SKIP_FILE
    if cannot_tell == "no_snapshot":
        monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "nothing"))
    elif cannot_tell == "unreadable_record":
        record_path.write_bytes(b"{not json")
    else:
        record_path.write_text(json.dumps({"reason": f"host {HOST}", "rev": 12, "since": "x"}), encoding="utf-8")
    assert await inbox.sync_edge_build_skipped() == "unknown"
    assert _row(coll) == before


# ---------------------------------------------------------------------------------------------------------
# Registration, text and category


@pytest.mark.asyncio
async def test_the_check_runs_next_to_the_bundle_trim_check(monkeypatch) -> None:
    assert inbox.CHECK_LABELS["edge_build_skipped"]
    for name in ("sync_licence", "sync_ai_guard", "sync_audit_trail", "sync_intranet_not_applied",
                 "sync_unknown_modules", "sync_appeal_base", "sync_password_list", "sync_siem_export_path"):
        monkeypatch.setattr(inbox, name, AsyncMock(return_value=None))
    monkeypatch.setattr(inbox, "sync_envoy_certs_incomplete", AsyncMock(return_value="complete"))
    monkeypatch.setattr(inbox, "sync_edge_bundle_trimmed", AsyncMock(return_value="not_trimmed"))
    for name in ("sync_dlp_flags", "sync_agents_not_checked_in", "sync_lookalike_blocks"):
        monkeypatch.setattr(producers, name, AsyncMock(return_value=0))
    check = AsyncMock(return_value="unknown")
    monkeypatch.setattr(inbox, "sync_edge_build_skipped", check)
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    results = await inbox.sync_producers()
    check.assert_awaited_once()
    names = list(results)
    assert names.index("edge_build_skipped") == names.index("edge_bundle_trim") + 1
    assert results["edge_build_skipped"] is False  # not known is a check that did not answer
    for answer in ("skipped", "ok", "off"):
        check.return_value = answer
        assert (await inbox.sync_producers())["edge_build_skipped"] is True, answer


def test_the_guidance_is_the_w8_text() -> None:
    assert inbox.GUIDANCE[NAME] == (TITLE, WHAT_TO_DO)
    assert inbox.guidance(NAME) == (TITLE, WHAT_TO_DO)


@pytest.mark.parametrize("severity", ["warning", "critical"])
@pytest.mark.parametrize("name", ["edge.bundle_trimmed", "edge.build_skipped"])
def test_the_edge_notices_are_system_notices(name, severity) -> None:
    """RULING (CTO) EDGE NOTICE CATEGORY (cleared by W8): both edge notices are system notices, at any severity."""
    assert preferences.category_for(name, severity) == "system"
