"""W11 s07a round 3b (RULINGS (CTO) W11 s07a ROUND 3b, 25 Dec): check the end before writing, allow overrides fail
closed, log once, the no-end words.

1. FINDING W11-ALLOW-WRITE-BEFORE-EXPIRY-CHECK (P2): ``add_exception``, ``set_override`` and ``add_blocklist`` wrote
   the entry (and its audit row and publish) before ``set_rule_expiry`` refused a bad ``expires_at``, so the caller
   got a 500 and the rule stayed with no end. A bad value now answers 422 ``invalid_expires_at`` and writes nothing.
2. An override whose verdict is allow (or one the reader cannot tell) fails closed on an end that cannot be read or
   does not parse: not active on the sidecar, swept, left out of the edge bundle. A block (and an rbi) override
   stays, as in W3-X r4.
3. The warning for a stored end that does not parse is logged once per (kind, field) per process, with a bounded memo
   (``UNPARSEABLE_WARN_MEMO_CAP``); the counters still count every read.
4. The write parser's no-end words (``rule_expiry.NO_END_WORDS``: never, none, null, after strip, any case) are
   permanent on the read side too (sidecar, builder, sweep) and are not counted. Any other text that is not a time
   stays unparseable.
"""

from __future__ import annotations

import copy
import logging
from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from sidecar.app import admin, blocklist_local, config, whitelist_local
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.policy import repository
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_rule_expiry import _principal, redis  # noqa: F401  (redis is a fixture)
from sidecar.tests.test_w11_s07a_round2 import FUTURE, _keep_the_suffix_table  # noqa: F401  (autouse fixture)
from sidecar.tests.test_w11_s07a_round3 import (
    GARBAGE,
    OVERRIDES_KEY,
    TENANT,
    _builder_count,
    _expiry_reads,
    _redis,
    _sidecar_count,
)
from sidecar.tests.test_w11_s07a_suffix_expiry import (  # noqa: F401  (env is a fixture)
    EXPIRY_KEY,
    LIVE_EXPIRY,
    T0,
    T0_MS,
    _build,
    _edge_l1,
    _exact_file,
    _inner,
    _suffix_entries,
    env,
)

WHITELIST_KEY = get_tenant_key("swg:whitelist", tenant_id=TENANT)
BLOCKLIST_KEY = get_tenant_key("swg:blocklist", tenant_id=TENANT)
# Values the write parser refuses: not a time, a time that is not a date, a date that is not one, a word it does not
# know.
BAD_ENDS = (*GARBAGE, "2026-13-45", "nope")
# The write parser's no-end words as they may be stored: any case, with blanks around.
NO_END_STORED = ("never", " NULL ", "None", b"never")


@pytest.fixture(autouse=True)
def _fresh_warning_memo(monkeypatch):
    """Each test starts with an empty memo of logged fields (the memo lives as long as the process)."""
    monkeypatch.setattr(rule_expiry, "_unparseable_warned", set(), raising=False)


def _unparseable_lines(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if "does not parse" in r.getMessage()]


def _all_counts() -> dict[str, float]:
    return {k: _sidecar_count(k) + _builder_count(k) for k in (*rule_expiry.KINDS, "other")}


def _passthrough_facade(monkeypatch) -> None:
    """The classifier facade the repository reads through, calling Redis directly."""
    from sidecar.app import classifier
    from sidecar.app.policy.deps import set_classifier_facade
    from sidecar.tests.test_w11_s05b_bundle_trim import _passthrough

    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    set_classifier_facade(classifier)


def _expiry_hget_fails(fake: FakeRedis) -> None:
    """``swg:rule_expiry`` cannot be read; every other key can."""
    real = fake.hget

    async def hget(key, field):
        if key == EXPIRY_KEY:
            raise ConnectionError("redis gone")
        return await real(key, field)

    fake.hget = hget


# ---------------------------------------------------------------------------------------------------------
# 1. The writers check expires_at before anything is written


@pytest.fixture
def writers(monkeypatch, redis):  # noqa: F811  (the fixture above)
    """The three add routes on a fake Redis, with every side effect recorded: audit row, cache bump, local replica
    note and publish, edge rebuild nudge."""
    from sidecar.app.edge_policy import hooks

    effects = {
        "audit": AsyncMock(),
        "invalidate": AsyncMock(),
        "manual": AsyncMock(),
        "wl_note": MagicMock(),
        "wl_publish": AsyncMock(),
        "bl_note": MagicMock(),
        "bl_publish": AsyncMock(),
        "rebuild": MagicMock(),
    }
    monkeypatch.setattr(admin, "_write_audit_before", effects["audit"])
    monkeypatch.setattr(admin, "invalidate_domain_cache_pattern", effects["invalidate"])
    monkeypatch.setattr(admin, "whitelist_manager", MagicMock(note_manual_whitelist=effects["manual"]))
    monkeypatch.setattr(whitelist_local, "note_local_add", effects["wl_note"])
    monkeypatch.setattr(whitelist_local, "publish_add", effects["wl_publish"])
    monkeypatch.setattr(whitelist_local, "_current_policy_generation", AsyncMock(return_value=1))
    monkeypatch.setattr(blocklist_local, "note_local_add", effects["bl_note"])
    monkeypatch.setattr(blocklist_local, "publish_add", effects["bl_publish"])
    monkeypatch.setattr(blocklist_local, "_current_policy_generation", AsyncMock(return_value=1))
    monkeypatch.setattr(hooks, "schedule_edge_policy_rebuild", effects["rebuild"])
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    return redis, effects


def _calls(principal):
    return {
        "exceptions_add_allow": lambda end: admin.add_exception(
            admin.ExceptionAddRequest(kind="allow", domain="w.example", expires_at=end), principal),
        "exceptions_add_block": lambda end: admin.add_exception(
            admin.ExceptionAddRequest(kind="block", domain="w.example", expires_at=end), principal),
        "exceptions_add_override": lambda end: admin.add_exception(
            admin.ExceptionAddRequest(kind="override", domain="w.example", verdict="allow", expires_at=end),
            principal),
        "override_set_allow": lambda end: admin.set_override(
            admin.OverrideSetRequest(url="https://w.example/", verdict="allow", expires_at=end), principal),
        "override_set_block": lambda end: admin.set_override(
            admin.OverrideSetRequest(url="https://w.example/", verdict="block", expires_at=end), principal),
        "blocklist_add": lambda end: admin.add_blocklist(
            admin.BlocklistAddRequest(domain="w.example", expires_at=end), principal),
    }


ROUTES = tuple(_calls(None))


@pytest.mark.asyncio
@pytest.mark.parametrize("end", BAD_ENDS)
@pytest.mark.parametrize("route", ROUTES)
async def test_a_bad_end_time_answers_422_and_writes_nothing(writers, route, end) -> None:
    redis, effects = writers
    before = (copy.deepcopy(redis._sets), copy.deepcopy(redis._hashes), copy.deepcopy(redis._data))
    with pytest.raises(HTTPException) as err:
        await _calls(_principal())[route](end)
    assert err.value.status_code == 422
    assert err.value.detail["code"] == admin.INVALID_EXPIRES_AT == "invalid_expires_at"
    assert end not in err.value.detail["message"]
    # Nothing written: no list member, no end time, no override, no audit row, no publish or rebuild nudge.
    assert (redis._sets, redis._hashes, redis._data) == before
    assert "w.example" not in redis._sets.get(WHITELIST_KEY, set()) | redis._sets.get(BLOCKLIST_KEY, set())
    assert not redis._hashes.get(EXPIRY_KEY) and not redis._hashes.get(OVERRIDES_KEY)
    for name, effect in effects.items():
        assert not effect.called, name
    assert rule_expiry._local_expiry == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ROUTES)
async def test_a_good_end_time_or_none_writes_as_before(writers, route) -> None:
    """Pin (passes before): a time is stored with the entry; ``never`` or none stores the entry with no end."""
    redis, effects = writers
    kind = {"exceptions_add_allow": "allow", "exceptions_add_block": "block", "blocklist_add": "block"}.get(
        route, "override")
    await _calls(_principal())[route](FUTURE)
    assert redis._hashes[EXPIRY_KEY][f"{kind}:w.example"] == rule_expiry.parse_expires_at(FUTURE).isoformat()
    assert effects["audit"].called
    for end in ("never", None):
        redis._hashes.pop(EXPIRY_KEY, None)
        await _calls(_principal())[route](end)
        assert f"{kind}:w.example" not in redis._hashes.get(EXPIRY_KEY, {})
    if kind == "allow":
        assert "w.example" in redis._sets[WHITELIST_KEY]
    elif kind == "block":
        assert "w.example" in redis._sets[BLOCKLIST_KEY]
    else:
        assert redis._hashes[OVERRIDES_KEY]["w.example"] in ("allow", "block")


# ---------------------------------------------------------------------------------------------------------
# 2. An allow-verdict override fails closed on an end that cannot be read or does not parse


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
async def test_is_rule_active_keeps_an_override_only_by_its_verdict(monkeypatch, value) -> None:
    _redis(monkeypatch, {"override:o.test": value})
    active = rule_expiry.is_rule_active
    assert await active(TENANT, "override", "o.test", verdict="allow") is False
    assert await active(TENANT, "override", "www.o.test", verdict="allow") is False
    assert await active(TENANT, "override", "o.test", verdict="block") is True
    assert await active(TENANT, "override", "o.test", verdict=b"block") is True
    assert await active(TENANT, "override", "o.test", verdict="rbi") is True
    # A verdict that cannot be told is read as an allow.
    for verdict in (None, "", "Block", "deny", b"\xff"):
        assert await active(TENANT, "override", "o.test", verdict=verdict) is False, verdict
    assert await active(TENANT, "override", "o.test") is False


@pytest.mark.asyncio
async def test_with_the_end_times_unreadable_an_allow_override_stops_and_a_block_override_stays(monkeypatch) -> None:
    fake = _redis(monkeypatch, {"override:o.test": FUTURE})
    _expiry_hget_fails(fake)
    active = rule_expiry.is_rule_active
    assert await active(TENANT, "override", "o.test", verdict="allow") is False
    assert await active(TENANT, "override", "o.test") is False
    assert await active(TENANT, "override", "o.test", verdict="block") is True
    assert await active(TENANT, "override", "o.test", verdict="rbi") is True
    # The kinds without a verdict are as in W3-X r4.
    assert await active(TENANT, "allow", "o.test") is False
    assert await active(TENANT, "block", "o.test") is True


@pytest.mark.asyncio
@pytest.mark.parametrize("unreadable", [False, True], ids=["garbage-end", "unreadable-end"])
async def test_the_override_readers_pass_the_verdict_they_read(monkeypatch, unreadable) -> None:
    """``get_override`` (the CONNECT path) and ``PolicyRedisBatch.load`` (classify) read the verdict from
    ``swg:overrides`` and hand it to ``is_rule_active``: the allow override is dropped, the block one kept."""
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    fake = _redis(monkeypatch, {"override:allowov.test": "garbage", "override:blockov.test": "garbage"})
    fake.hashes[OVERRIDES_KEY] = {"allowov.test": "allow", "blockov.test": "block", "liveov.test": "allow"}
    fake.hashes[EXPIRY_KEY]["override:liveov.test"] = FUTURE
    if unreadable:
        _expiry_hget_fails(fake)
    _passthrough_facade(monkeypatch)
    assert await repository.get_override("https://allowov.test/", tenant_id=TENANT) is None
    assert await repository.get_override("https://blockov.test/", tenant_id=TENANT) == "block"
    batch = await repository.PolicyRedisBatch.load("https://allowov.test/", tenant_id=TENANT)
    assert batch.override is None
    batch = await repository.PolicyRedisBatch.load("https://blockov.test/", tenant_id=TENANT)
    assert batch.override == "block"
    # A readable live end: the allow override applies (pin).
    if not unreadable:
        assert await repository.get_override("https://liveov.test/", tenant_id=TENANT) == "allow"
        assert (await repository.PolicyRedisBatch.load("https://liveov.test/", tenant_id=TENANT)).override == "allow"


@pytest.mark.asyncio
async def test_the_sweep_removes_an_allow_override_on_an_end_that_does_not_parse_and_keeps_a_block_one(
    monkeypatch,
) -> None:
    fake = _redis(monkeypatch, {"override:allowov.test": "garbage", "override:blockov.test": "garbage",
                                "override:rbiov.test": "garbage", "override:orphan.test": "garbage"})
    fake.hashes[OVERRIDES_KEY] = {"allowov.test": "allow", "blockov.test": "block", "rbiov.test": "rbi"}
    calls: list[tuple[str, str]] = []

    async def remove_one(kind, domain, tenant_id):
        calls.append((kind, domain))
        await rule_expiry.clear_rule_expiry(tenant_id, kind, domain)

    monkeypatch.setattr(rule_expiry, "_remove_one", remove_one)
    out = await rule_expiry.sweep_expired_rules()
    # orphan.test has no verdict: read as an allow.
    assert sorted((r["kind"], r["domain"]) for r in out) == [("override", "allowov.test"), ("override", "orphan.test")]
    assert sorted(calls) == [("override", "allowov.test"), ("override", "orphan.test")]
    assert set(fake.hashes[EXPIRY_KEY]) == {"override:blockov.test", "override:rbiov.test"}


@pytest.mark.asyncio
async def test_the_sweep_leaves_an_override_whose_verdict_it_cannot_read_for_the_next_run(monkeypatch) -> None:
    """Removal cannot be undone, and the decision path reads the verdict itself: a verdict that cannot be read this
    run leaves the override (an allow on a bad end is still swept)."""
    fake = _redis(monkeypatch, {"override:o.test": "garbage", "allow:a.test": "garbage"})
    real = fake.hget

    async def hget(key, field):
        if key == OVERRIDES_KEY:
            raise ConnectionError("redis gone")
        return await real(key, field)

    fake.hget = hget
    removed = AsyncMock()
    monkeypatch.setattr(rule_expiry, "_remove_one", removed)
    out = await rule_expiry.sweep_expired_rules()
    assert [(r["kind"], r["domain"]) for r in out] == [("allow", "a.test")]
    removed.assert_awaited_once_with("allow", "a.test", TENANT)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
async def test_the_bundle_leaves_out_an_allow_override_on_an_end_that_does_not_parse(env, monkeypatch, value):
    """The edge receives override hosts only (``override_exact``, plus the ``block_bloom`` marker for older
    filters), and defers them to the sidecar. An allow override on a bad end is left out: the edge answers that host
    from its lists (``listed.test`` keeps its own live allow) or as any other host. A block or rbi override stays."""
    redis, root = env
    redis.hashes[OVERRIDES_KEY] = {"allowov.test": "allow", "listed.test": "allow", "oddov.test": "deny",
                                   "blockov.test": "block", "rbiov.test": "rbi", "liveov.test": "allow"}
    expiry = {**LIVE_EXPIRY, **{f"override:{h}": value for h in ("allowov.test", "listed.test", "oddov.test",
                                                                  "blockov.test", "rbiov.test")},
              "override:liveov.test": (T0 + timedelta(hours=1)).isoformat()}  # the builder's clock is T0
    out, d = await _build(monkeypatch, redis, root, "ov", expiry=expiry)
    assert not out.get("skipped"), out
    inner = _inner(d)
    for host in ("allowov.test", "oddov.test"):
        assert _edge_l1(inner, host, T0_MS) == ["Miss", "Miss"], host
    assert _edge_l1(inner, "listed.test", T0_MS) == ["Allow", "AllowExact"]
    assert "listed.test" in _exact_file(d)["allow"]
    for host in ("blockov.test", "rbiov.test", "liveov.test"):
        assert _edge_l1(inner, host, T0_MS) == ["Miss", "Override"], host
    assert await sb._load_override_hosts(TENANT) == {"blockov.test", "rbiov.test", "liveov.test"}


# ---------------------------------------------------------------------------------------------------------
# 3. Logged once per (kind, field) per process; counted on every read


@pytest.mark.asyncio
async def test_two_reads_of_one_bad_field_give_one_warning_and_two_counts(monkeypatch, caplog) -> None:
    _redis(monkeypatch, {"allow:a.test": "garbage", "block:b.test": "garbage"})
    monkeypatch.setattr(rule_expiry, "_remove_one", AsyncMock())
    before = {k: _sidecar_count(k) for k in ("allow", "block")}
    with caplog.at_level(logging.WARNING, logger=rule_expiry.__name__):
        for _ in range(2):
            await rule_expiry.is_rule_active(TENANT, "allow", "a.test")
            await rule_expiry.is_rule_active(TENANT, "block", "b.test")
        await rule_expiry.sweep_expired_rules()
    assert {k: _sidecar_count(k) - before[k] for k in before} == {"allow": 3, "block": 3}
    lines = _unparseable_lines(caplog)
    assert len(lines) == 2, lines
    assert "field=allow:a.test" in lines[0] and "field=block:b.test" in lines[1]


@pytest.mark.asyncio
async def test_the_builder_logs_each_bad_field_once_over_many_builds_and_counts_every_read(env, monkeypatch, caplog):
    redis, root = env
    reads = _expiry_reads(redis)
    redis.sets["allow"] |= {"garbage.test"}
    expiry = {**LIVE_EXPIRY, "allow:garbage.test": "garbage", "block:blocked.test": "garbage"}
    before = {k: _builder_count(k) for k in ("allow", "block")}
    with caplog.at_level(logging.WARNING, logger=sb.__name__):
        for name in ("one", "two"):
            out, _d = await _build(monkeypatch, redis, root, name, expiry=expiry)
            assert not out.get("skipped"), out
    assert {k: _builder_count(k) - before[k] for k in before} == {"allow": reads[0], "block": reads[0]}
    assert reads[0] >= 6
    lines = _unparseable_lines(caplog)
    assert sorted(line.split(" field=")[1].split(" ")[0] for line in lines) == [
        "allow:garbage.test", "block:blocked.test"], lines


def test_the_memo_stays_bounded(monkeypatch, caplog) -> None:
    assert rule_expiry.UNPARSEABLE_WARN_MEMO_CAP == 1024
    before = _sidecar_count("allow")
    with caplog.at_level(logging.WARNING, logger=rule_expiry.__name__):
        for i in range(3 * rule_expiry.UNPARSEABLE_WARN_MEMO_CAP):
            rule_expiry._note_unparseable("allow", f"allow:h{i}.test")
            assert len(rule_expiry._unparseable_warned) <= rule_expiry.UNPARSEABLE_WARN_MEMO_CAP
    assert _sidecar_count("allow") - before == 3 * rule_expiry.UNPARSEABLE_WARN_MEMO_CAP
    # Past the cap the memo is cleared, so new fields are still logged (and an old one may be logged again).
    assert len(_unparseable_lines(caplog)) == 3 * rule_expiry.UNPARSEABLE_WARN_MEMO_CAP
    monkeypatch.setattr(rule_expiry, "UNPARSEABLE_WARN_MEMO_CAP", 4)
    monkeypatch.setattr(rule_expiry, "_unparseable_warned", set())
    firsts = [rule_expiry._first_unparseable_warning("sidecar", "allow", f"allow:{i % 6}") for i in range(12)]
    assert len(rule_expiry._unparseable_warned) <= 4
    assert firsts[:4] == [True] * 4


# ---------------------------------------------------------------------------------------------------------
# 4. The no-end words


def test_read_and_write_use_one_set_of_no_end_words_matched_the_same_way(monkeypatch) -> None:
    """Pin: ``parse_expires_at`` (write) and every reader go through ``rule_expiry.NO_END_WORDS`` with one match
    (``is_no_end_text``: strip, any case). Swapping the set moves both sides together."""
    assert rule_expiry.NO_END_WORDS == frozenset({"never", "none", "null"})
    for text in ("never", "NEVER", " None ", "\tnull\n", "Null"):
        assert rule_expiry.parse_expires_at(text) is None
        assert rule_expiry.is_no_end_text(text) is True
        assert repository._stored_end_text(text) is None
    for text in ("nope", "2026-13-45", "never!", "nev er", "nil", "0"):
        with pytest.raises(ValueError):
            rule_expiry.parse_expires_at(text)
        assert rule_expiry.is_no_end_text(text) is False
        assert repository._stored_end_text(text) == text
    monkeypatch.setattr(rule_expiry, "NO_END_WORDS", frozenset({"forever"}))
    assert rule_expiry.parse_expires_at(" Forever ") is None
    with pytest.raises(ValueError):
        rule_expiry.parse_expires_at("never")
    assert repository._stored_end_text("forever") is None
    assert repository._stored_end_text("never") == "never"
    assert sb.is_no_end_text is rule_expiry.is_no_end_text


@pytest.mark.asyncio
async def test_the_no_end_word_swap_reaches_the_readers(monkeypatch) -> None:
    monkeypatch.setattr(rule_expiry, "NO_END_WORDS", frozenset({"forever"}))
    _redis(monkeypatch, {"allow:a.test": "forever", "allow:b.test": "never"})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is True
    assert await rule_expiry.is_rule_active(TENANT, "allow", "b.test") is False


@pytest.mark.asyncio
@pytest.mark.parametrize("value", NO_END_STORED, ids=["never", "NULL-padded", "None", "bytes-never"])
async def test_a_stored_no_end_word_is_permanent_on_the_sidecar_and_not_counted(monkeypatch, caplog, value) -> None:
    _passthrough_facade(monkeypatch)
    _redis(monkeypatch, {"allow:a.test": value, "wildcard:*.w.test": value, "block:b.test": value,
                         "override:o.test": value, "wildcard:*.base.test": value})
    before = _all_counts()
    with caplog.at_level(logging.WARNING, logger=rule_expiry.__name__):
        assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is True
        assert await rule_expiry.is_rule_active(TENANT, "allow", "www.a.test") is True
        assert await rule_expiry.is_rule_active(TENANT, "wildcard", "*.w.test") is True
        assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True
        assert await rule_expiry.is_rule_active(TENANT, "override", "o.test", verdict="allow") is True
        assert rule_expiry.is_expired_sync(TENANT, "allow", "a.test") is False
        # No end time: the answer may be cached as any permanent allow.
        assert await repository.allow_rests_on_timed_rule("a.test", tenant_id=TENANT, kinds=("allow",)) is False
        assert await repository.tenant_suffix_allow_state("x.base.test", "base.test", tenant_id=TENANT) == (True,
                                                                                                           False)
    assert _all_counts() == before
    assert not _unparseable_lines(caplog)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", NO_END_STORED, ids=["never", "NULL-padded", "None", "bytes-never"])
async def test_the_sweep_keeps_a_stored_no_end_word_and_does_not_count_it(monkeypatch, value) -> None:
    fake = _redis(monkeypatch, {"allow:a.test": value, "wildcard:*.w.test": value, "override:o.test": value})
    fake.hashes[OVERRIDES_KEY] = {"o.test": "allow"}
    removed = AsyncMock()
    monkeypatch.setattr(rule_expiry, "_remove_one", removed)
    before = _all_counts()
    assert await rule_expiry.sweep_expired_rules() == []
    removed.assert_not_awaited()
    assert _all_counts() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["never", " NULL ", "None"], ids=["never", "NULL-padded", "None"])
async def test_the_builder_reads_a_stored_no_end_word_as_permanent_and_does_not_count_it(env, monkeypatch, value):
    redis, root = env
    redis.hashes[OVERRIDES_KEY] = {"ov.test": "allow"}
    expiry = {**LIVE_EXPIRY, "allow:listed.test": value, "wildcard:*.timedbase.com": value, "override:ov.test": value}
    before = _all_counts()
    out, d = await _build(monkeypatch, redis, root, "noend", expiry=expiry)
    assert not out.get("skipped"), out
    inner = _inner(d)
    # The allow stays, with no end time (it was the only timed allow, so there is no allow_expires at all).
    assert "listed.test" in _exact_file(d)["allow"]
    assert "allow_expires" not in inner
    assert _edge_l1(inner, "listed.test", T0_MS) == ["Allow", "AllowExact"]
    # The wildcard base stays in the table, permanent (no suffix_allow_expires entry).
    assert "timedbase.com" in _suffix_entries(inner)
    assert "timedbase.com" not in inner.get("suffix_allow_expires", {})
    assert _edge_l1(inner, "ov.test", T0_MS) == ["Miss", "Override"]
    assert _all_counts() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["nope", "2026-13-45"])
async def test_other_text_that_is_not_a_time_stays_unparseable(env, monkeypatch, value):
    redis, root = env
    before = _builder_count("allow")
    out, d = await _build(monkeypatch, redis, root, "nope", expiry={**LIVE_EXPIRY, "allow:listed.test": value})
    assert not out.get("skipped"), out
    assert "listed.test" not in _exact_file(d)["allow"]
    assert _builder_count("allow") > before

    fake = _redis(monkeypatch, {"allow:a.test": value, "block:b.test": value})
    before = _sidecar_count("allow")
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True
    assert _sidecar_count("allow") - before == 1
    removed = AsyncMock()
    monkeypatch.setattr(rule_expiry, "_remove_one", removed)
    assert [(r["kind"], r["domain"]) for r in await rule_expiry.sweep_expired_rules()] == [("allow", "a.test")]
    assert set(fake.hashes[EXPIRY_KEY]) == {"allow:a.test", "block:b.test"}  # _remove_one is mocked here
