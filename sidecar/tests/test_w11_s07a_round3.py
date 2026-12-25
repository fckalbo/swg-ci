"""W11 s07a round 3 (FINDING W11-EXPIRY-UNPARSEABLE-PERMANENT, P2; CTO ruling 25 Dec): an end time that cannot be
read stops the allow.

A stored ``swg:rule_expiry`` value that is not empty but does not parse was read as "no end time": on the sidecar
``get_rule_expiry`` cached None and ``is_rule_active`` treated the rule as permanent; the edge snapshot builder skipped
the field (``continue``), so the bundle carried the allow with no end. Now:

- sidecar: such a value reads as the unreadable case (``RuleExpiryUnparseable``): an allow or a wildcard does not apply,
  a block or an override may stay. It is never cached as None: after one such read a process without Redis still does
  not answer "permanent". ``tenant_suffix_allow_state`` gives ``(False, True)`` for one on the base's own field or a
  parent's. ``swg_rule_expiry_unparseable_total{kind}`` counts each read, with one warning that names the kind and the
  field (not the value);
- builder: an allow or wildcard with such an end is left out of the bundle (lists, ``allow_expires``,
  ``suffix_allow_expires``); a block or an override stays; the build still publishes (not round 2's F7
  ``rule_expiry_unreadable`` skip). ``swg_edge_rule_expiry_unparseable_total{kind}`` counts each read.

The filter already reads a malformed ``allow_expires`` entry as ended: pinned in ``my-wasm-filter/src/
suffix_expiry_tests.rs`` (round 3 section).

Round 3b (``test_w11_s07a_round3b.py``) changes four things these tests pinned: an override stays only by its verdict
(``block`` here), ``never`` is a no-end word (permanent), and the warning is logged once per kind and field (the
counters still count every read). The memo of those warnings is emptied before each test here.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from unittest.mock import AsyncMock

import pytest
from prometheus_client import REGISTRY

from sidecar.app import blocklist_local, whitelist_local
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.suffix_compiler import CDN_CLASS_TENANT, VERDICT_ALLOW
from sidecar.app.policy import repository
from sidecar.app.policy.models import PolicyOutcome
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_rule_expiry import redis  # noqa: F401  (a fixture: the fake Redis the remove paths use)
from sidecar.tests.test_w11_s05b_bundle_trim import _sidecar_answer
from sidecar.tests.test_w11_s07a_round2 import (  # noqa: F401  (_keep_the_suffix_table is an autouse fixture)
    FUTURE,
    PAST,
    _connect_reason,
    _keep_the_suffix_table,
    _table,
    _tenant,
)
from sidecar.tests.test_w11_s07a_suffix_expiry import (  # noqa: F401  (env is a fixture)
    EXPIRY_KEY,
    LIVE_EXPIRY,
    T0,
    T0_MS,
    VERSION_KEY,
    _build,
    _current,
    _edge_l1,
    _exact_file,
    _inner,
    _suffix_entries,
    env,
    ms,
)

# A value that is not a time at all, and one that looks like one but is not a date.
GARBAGE = ("garbage", "2026-13-45T99:00:00Z")
TENANT = "global"
OVERRIDES_KEY = get_tenant_key("swg:overrides", tenant_id=TENANT)


def _count(name: str, kind: str) -> float:
    return REGISTRY.get_sample_value(name, {"kind": kind}) or 0.0


def _sidecar_count(kind: str) -> float:
    return _count("swg_rule_expiry_unparseable_total", kind)


def _builder_count(kind: str) -> float:
    return _count("swg_edge_rule_expiry_unparseable_total", kind)


def _redis(monkeypatch, expiry: dict) -> FakeRedis:
    """A fake Redis holding ``swg:rule_expiry`` and nothing else, and an empty process overlay."""
    fake = FakeRedis()
    fake.hashes[EXPIRY_KEY] = dict(expiry)
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    return fake


@pytest.fixture(autouse=True)
def _fresh_warning_memo(monkeypatch):
    """Round 3b logs each bad field once per process: start every test with an empty memo."""
    monkeypatch.setattr(rule_expiry, "_unparseable_warned", set(), raising=False)


def _not_allowed(decision) -> None:
    """Neither the whitelist nor the suffix branch allowed; no override: ``UNKNOWN`` (threat-feed cache, then the
    classifier)."""
    assert decision.hit_type not in ("whitelist", "suffix_allow"), decision
    assert decision.outcome == PolicyOutcome.UNKNOWN, decision


# ---------------------------------------------------------------------------------------------------------
# The sidecar: rule_expiry


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
async def test_an_end_time_that_does_not_parse_stops_an_allow_and_a_wildcard_and_keeps_a_block_and_override(
    monkeypatch, value
) -> None:
    _redis(monkeypatch, {"allow:a.test": value, "wildcard:*.w.test": value, "block:b.test": value,
                         "override:o.test": value})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "allow", "www.a.test") is False  # the www sibling shares it
    assert await rule_expiry.is_rule_active(TENANT, "wildcard", "*.w.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True
    # Round 3b: an override stays by its verdict (a block override here; an allow override fails closed).
    assert await rule_expiry.is_rule_active(TENANT, "override", "o.test", verdict="block") is True


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [" ", b"\xff\xfe-not-utf-8"], ids=["blank", "not-utf-8"])
async def test_other_values_that_are_there_but_not_a_time_stop_an_allow(monkeypatch, value) -> None:
    """Only an empty value means "no end time" (as before; round 3b adds the write parser's no-end words). Text the
    writer never stores (it stores ISO times and deletes the field for none), and bytes that are not UTF-8, are not a
    time either."""
    _redis(monkeypatch, {"allow:a.test": value, "block:b.test": value})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True


@pytest.mark.asyncio
async def test_an_empty_or_absent_end_time_is_still_permanent(monkeypatch) -> None:
    """Pin: the fix is for values that are there. No value, or an empty one, is no end time, as before."""
    _redis(monkeypatch, {"allow:empty.test": ""})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "empty.test") is True
    assert await rule_expiry.is_rule_active(TENANT, "allow", "absent.test") is True
    assert await rule_expiry.is_rule_active(TENANT, "wildcard", "*.absent.test") is True


@pytest.mark.asyncio
async def test_a_live_end_on_one_alias_does_not_hide_one_that_does_not_parse_on_the_other(monkeypatch) -> None:
    """The www sibling shares the rule. Before, the first alias with a live end answered and the other was not read,
    so ``example.com`` was allowed and ``www.example.com`` was too (its own value read as permanent). Both aliases are
    read: an allow is off by either name; a block whose other alias has ended stays, as with an unreadable read."""
    _redis(monkeypatch, {"allow:alias.test": FUTURE, "allow:www.alias.test": "garbage",
                         "block:blk.test": PAST, "block:www.blk.test": "garbage"})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "alias.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "allow", "www.alias.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "blk.test") is True
    assert await rule_expiry.is_rule_active(TENANT, "block", "www.blk.test") is True


@pytest.mark.asyncio
async def test_after_a_read_that_does_not_parse_a_process_without_redis_still_does_not_answer_permanent(
    monkeypatch,
) -> None:
    _redis(monkeypatch, {"allow:a.test": "garbage", "wildcard:*.w.test": "garbage", "block:b.test": "garbage"})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "wildcard", "*.w.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True

    # Redis gone: the process overlay answers. It must not hold "no end time" (None) for those fields.
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "wildcard", "*.w.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True
    assert rule_expiry.is_expired_sync(TENANT, "allow", "a.test") is True
    assert rule_expiry.is_expired_sync(TENANT, "allow", "www.a.test") is True
    assert rule_expiry.is_expired_sync(TENANT, "wildcard", "*.w.test") is True
    assert rule_expiry.is_expired_sync(TENANT, "block", "b.test") is False
    # And the answer stays per request (cacheable: false): the field is not "untimed" either.
    assert await repository.allow_rests_on_timed_rule("a.test", tenant_id=TENANT, kinds=("allow",)) is True

    # Redis there but failing: unreadable, also not permanent.
    broken = FakeRedis()

    async def boom(*_a, **_k):
        raise ConnectionError("redis gone")

    broken.hget = boom
    monkeypatch.setattr(database_mod, "redis_client", broken)
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False


@pytest.mark.asyncio
async def test_a_later_good_value_replaces_one_that_did_not_parse(monkeypatch) -> None:
    fake = _redis(monkeypatch, {"allow:a.test": "garbage"})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    fake.hashes[EXPIRY_KEY]["allow:a.test"] = FUTURE
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is True
    assert rule_expiry.is_expired_sync(TENANT, "allow", "a.test") is False
    fake.hashes[EXPIRY_KEY]["allow:a.test"] = "garbage"
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    await rule_expiry.clear_rule_expiry(TENANT, "allow", "a.test")
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is True


@pytest.mark.asyncio
async def test_is_expired_sync_and_the_local_lists_read_it_as_ended_for_an_allow(monkeypatch) -> None:
    """``whitelist_local`` / ``blocklist_local`` (``is_expired_sync``) after the classify batch read the field."""
    _redis(monkeypatch, {"allow:a.test": "garbage", "block:b.test": "garbage"})
    monkeypatch.setitem(whitelist_local._bulk, TENANT, frozenset({"a.test"}))
    monkeypatch.setitem(blocklist_local._bulk, TENANT, frozenset({"b.test"}))
    monkeypatch.setattr(whitelist_local, "_overlay", {})
    monkeypatch.setattr(blocklist_local, "_overlay", {})
    assert await rule_expiry.is_rule_active(TENANT, "allow", "a.test") is False
    assert await rule_expiry.is_rule_active(TENANT, "block", "b.test") is True
    assert rule_expiry.is_expired_sync(TENANT, "allow", "a.test") is True
    assert whitelist_local.is_domain_whitelisted(TENANT, "a.test") is False
    assert whitelist_local.is_domain_whitelisted(TENANT, "www.a.test") is False
    assert rule_expiry.is_expired_sync(TENANT, "block", "b.test") is False
    assert blocklist_local.is_domain_blocklisted(TENANT, "b.test") is True


@pytest.mark.asyncio
async def test_the_sidecar_counter_goes_up_by_one_per_read_with_one_warning_naming_kind_and_field(
    monkeypatch, caplog
) -> None:
    value = "2026-13-45T99:00:00Z"
    _redis(monkeypatch, {"allow:a.test": value, "wildcard:*.w.test": value, "block:b.test": value,
                         "override:o.test": value, "allow:fine.test": FUTURE})
    before = {k: _sidecar_count(k) for k in rule_expiry.KINDS}
    with caplog.at_level(logging.WARNING, logger=rule_expiry.__name__):
        await rule_expiry.is_rule_active(TENANT, "allow", "a.test")
        await rule_expiry.is_rule_active(TENANT, "allow", "a.test")
        await rule_expiry.is_rule_active(TENANT, "wildcard", "*.w.test")
        await rule_expiry.is_rule_active(TENANT, "block", "b.test")
        await rule_expiry.is_rule_active(TENANT, "override", "o.test", verdict="block")
        await rule_expiry.is_rule_active(TENANT, "allow", "fine.test")
    assert {k: _sidecar_count(k) - before[k] for k in rule_expiry.KINDS} == {
        "allow": 2, "wildcard": 1, "block": 1, "override": 1}
    # Round 3b: one warning per field (allow:a.test was read twice, counted twice, logged once).
    lines = [r.getMessage() for r in caplog.records if "does not parse" in r.getMessage()]
    assert len(lines) == 4, lines
    assert lines[0].count("kind=allow") == 1 and "field=allow:a.test" in lines[0]
    assert "field=wildcard:*.w.test" in lines[1] and "kind=wildcard" in lines[1]
    # The stored value itself is not logged.
    assert not [line for line in lines if value in line]


@pytest.mark.asyncio
async def test_the_sweep_removes_an_allow_or_wildcard_whose_end_does_not_parse_and_keeps_a_block_or_override(
    monkeypatch,
) -> None:
    """UPDATE 1 (grok, ``rule_expiry.py:326-328``): the leader sweep skipped a value it could not parse, so such an
    allow or wildcard stayed in ``swg:whitelist`` / the wildcard keys for ever. It is swept as ended (through the
    normal remove path), once; a block or an override with one stays. Every one is counted on every sweep that reads
    it, and a value that is not UTF-8 no longer stops the sweep for every other entry."""
    fake = _redis(monkeypatch, {"allow:a.test": "garbage", "wildcard:*.w.test": "2026-13-45T99:00:00Z",
                                "block:b.test": "garbage", "override:o.test": b"\xff\xfe",
                                "allow:old.test": PAST, "allow:live.test": FUTURE})
    fake.hashes[OVERRIDES_KEY] = {"o.test": "block"}  # round 3b: an override stays by its verdict
    calls: list[tuple[str, str, str]] = []

    async def remove_one(kind, domain, tenant_id):
        # What the real remove path leaves in swg:rule_expiry (it ends with clear_rule_expiry).
        calls.append((kind, domain, tenant_id))
        await rule_expiry.clear_rule_expiry(tenant_id, kind, domain)

    monkeypatch.setattr(rule_expiry, "_remove_one", remove_one)
    before = {k: _sidecar_count(k) for k in rule_expiry.KINDS}
    out = await rule_expiry.sweep_expired_rules()
    assert sorted((r["kind"], r["domain"], r["expires_at"] is None) for r in out) == [
        ("allow", "a.test", True), ("allow", "old.test", False), ("wildcard", "*.w.test", True)]
    assert sorted(calls) == [("allow", "a.test", TENANT), ("allow", "old.test", TENANT), ("wildcard", "*.w.test", TENANT)]
    assert {k: _sidecar_count(k) - before[k] for k in rule_expiry.KINDS} == {
        "allow": 1, "wildcard": 1, "block": 1, "override": 1}
    # The next run removes nothing more: the block and the override stay, counted again.
    calls.clear()
    assert await rule_expiry.sweep_expired_rules() == []
    assert calls == []
    assert set(fake.hashes[EXPIRY_KEY]) == {"block:b.test", "override:o.test", "allow:live.test"}
    assert {k: _sidecar_count(k) - before[k] for k in rule_expiry.KINDS} == {
        "allow": 1, "wildcard": 1, "block": 2, "override": 2}


@pytest.mark.asyncio
async def test_the_sweep_takes_an_allow_whose_end_does_not_parse_off_the_list_and_leaves_a_block(monkeypatch, redis):
    """The same through the real remove path (as ``test_rule_expiry.test_expired_allow_removed_trail_and_generation``):
    the allow leaves ``swg:whitelist`` with a trail row and a generation bump; the block stays on ``swg:blocklist``."""
    from unittest.mock import MagicMock

    from sidecar.app import admin_whitelist
    from sidecar.tests.test_rule_expiry import _bump

    audit = AsyncMock()
    monkeypatch.setattr(admin_whitelist, "write_audit_entry", audit)
    monkeypatch.setattr(admin_whitelist, "whitelist_manager", MagicMock(note_manual_whitelist=AsyncMock()))
    wl_local = MagicMock(note_local_remove=MagicMock(), publish_remove=AsyncMock(),
                         _current_policy_generation=AsyncMock(return_value=0))
    monkeypatch.setattr(admin_whitelist, "whitelist_local", wl_local)

    async def bump(tenant, domain):
        await _bump(redis, tenant, domain)

    monkeypatch.setattr(admin_whitelist, "invalidate_domain_cache_pattern", bump)
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    allow_key = get_tenant_key("swg:whitelist", tenant_id=TENANT)
    block_key = get_tenant_key("swg:blocklist", tenant_id=TENANT)
    await redis.sadd(allow_key, "bad-end.example")
    await redis.sadd(block_key, "bad-end-block.example")
    redis._hashes[EXPIRY_KEY] = {"allow:bad-end.example": "garbage", "block:bad-end-block.example": "garbage"}

    out = await rule_expiry.sweep_expired_rules()
    assert [(r["kind"], r["domain"]) for r in out] == [("allow", "bad-end.example")]
    assert "bad-end.example" not in redis._sets.get(allow_key, set())
    assert "allow:bad-end.example" not in redis._hashes[EXPIRY_KEY]
    assert await redis.get(get_tenant_key("swg:policy_generation", tenant_id=TENANT)) == "1"
    assert audit.await_count >= 1
    assert "bad-end-block.example" in redis._sets.get(block_key, set())
    assert redis._hashes[EXPIRY_KEY] == {"block:bad-end-block.example": "garbage"}
    assert await rule_expiry.sweep_expired_rules() == []


# ---------------------------------------------------------------------------------------------------------
# The sidecar: the decision paths (classify, CONNECT) and tenant_suffix_allow_state


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
async def test_classify_does_not_allow_on_an_end_time_that_does_not_parse(monkeypatch, value) -> None:
    _table(monkeypatch, [_tenant("timedbase.com")])
    # An exact allow.
    host = "exact.example-site.com"
    _not_allowed(await _sidecar_answer(monkeypatch, host, allows={host}, expiry={f"allow:{host}": value}))
    _not_allowed(await _sidecar_answer(monkeypatch, f"www.{host}", allows={host}, expiry={f"allow:{host}": value}))
    # A wildcard on an active base: the whitelist branch reads ``wildcard:*.<base>`` (only that field: round 2 open
    # question 2, P4 backlog), then the suffix branch reads both.
    star = {"wildcard:*.timedbase.com": value}
    _not_allowed(await _sidecar_answer(monkeypatch, "x.timedbase.com", wildcards={"timedbase.com"}, expiry=star))
    assert await _connect_reason(monkeypatch, "x.timedbase.com", wildcards={"timedbase.com"}, expiry=star) is None
    # The suffix branch on its own (the table the last publish left), for either field.
    for expiry in (star, {"wildcard:timedbase.com": value},
                   {"wildcard:*.timedbase.com": FUTURE, "wildcard:timedbase.com": value}):
        _not_allowed(await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry))
        assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry) is None, expiry


@pytest.mark.asyncio
async def test_classify_still_allows_with_a_good_end_time(monkeypatch) -> None:
    """Pin (passes before): a value that parses and is in the future still allows, for this request only."""
    _table(monkeypatch, [_tenant("timedbase.com")])
    host = "exact.example-site.com"
    decision = await _sidecar_answer(monkeypatch, host, allows={host}, expiry={f"allow:{host}": FUTURE})
    assert (decision.hit_type, decision.response["cacheable"]) == ("whitelist", False)
    decision = await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry={"wildcard:*.timedbase.com": FUTURE})
    assert (decision.hit_type, decision.response["cacheable"]) == ("suffix_allow", False)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
@pytest.mark.parametrize(
    "host,field",
    [
        ("x.timedbase.com", "wildcard:*.timedbase.com"),
        ("x.timedbase.com", "wildcard:timedbase.com"),
        # A parent of the host that is not the matched base: read in the same HMGET, so it is not skipped either.
        ("x.a.timedbase.com", "wildcard:*.a.timedbase.com"),
        ("x.a.timedbase.com", "wildcard:a.timedbase.com"),
    ],
    ids=["own-star", "own-bare", "parent-star", "parent-bare"],
)
async def test_tenant_suffix_allow_state_reads_a_value_that_does_not_parse_as_unreadable(
    monkeypatch, value, host, field
) -> None:
    from sidecar.app import classifier
    from sidecar.app.policy.deps import set_classifier_facade
    from sidecar.tests.test_w11_s05b_bundle_trim import _passthrough

    _redis(monkeypatch, {field: value, "wildcard:*.other.test": "garbage"})
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    set_classifier_facade(classifier)
    before = _sidecar_count("wildcard")
    assert await repository.tenant_suffix_allow_state(host, "timedbase.com", tenant_id=TENANT) == (False, True)
    # One count for the one field of this read that does not parse (another base's field is not read).
    assert _sidecar_count("wildcard") - before == 1

    # Without Redis, after a read left the overlay's mark for that field: the same.
    await rule_expiry.is_rule_active(TENANT, "wildcard", field.partition(":")[2])
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await repository.tenant_suffix_allow_state(host, "timedbase.com", tenant_id=TENANT) == (False, True)


@pytest.mark.asyncio
async def test_tenant_suffix_allow_state_with_good_end_times_is_as_in_round_2(monkeypatch) -> None:
    """Pin (passes before): own and parent ends that parse give round 2's answers."""
    from sidecar.app import classifier
    from sidecar.app.policy.deps import set_classifier_facade
    from sidecar.tests.test_w11_s05b_bundle_trim import _passthrough

    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    set_classifier_facade(classifier)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: T0)
    live, ended = (T0 + timedelta(hours=1)).isoformat(), (T0 - timedelta(hours=1)).isoformat()
    state = repository.tenant_suffix_allow_state
    _redis(monkeypatch, {})
    assert await state("x.a.timedbase.com", "timedbase.com", tenant_id=TENANT) == (True, False)
    _redis(monkeypatch, {"wildcard:*.timedbase.com": live, "wildcard:*.a.timedbase.com": ended})
    assert await state("x.a.timedbase.com", "timedbase.com", tenant_id=TENANT) == (True, True)
    _redis(monkeypatch, {"wildcard:timedbase.com": ended})
    assert await state("x.a.timedbase.com", "timedbase.com", tenant_id=TENANT) == (False, True)


# ---------------------------------------------------------------------------------------------------------
# The builder


def _expiry_reads(redis) -> list[int]:
    """Count the builder's HGETALLs of ``swg:rule_expiry`` (the counter goes up once per read per field)."""
    reads = [0]
    real = redis.hgetall

    async def counted(key):
        if "rule_expiry" in str(key):
            reads[0] += 1
        return await real(key)

    redis.hgetall = counted
    return reads


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
async def test_an_allow_with_an_end_time_that_does_not_parse_is_left_out_of_the_bundle(env, monkeypatch, value):
    redis, root = env
    redis.sets["allow"] |= {"garbage.test", "www.wgarbage.test"}
    expiry = {**LIVE_EXPIRY, "allow:garbage.test": value, "allow:wgarbage.test": value}
    out, d = await _build(monkeypatch, redis, root, "allow", expiry=expiry)
    assert not out.get("skipped"), out
    inner, exact = _inner(d), _exact_file(d)
    for host in ("garbage.test", "www.wgarbage.test", "wgarbage.test"):
        assert host not in exact["allow"], host
        assert _edge_l1(inner, host, T0_MS) == ["Miss", "Miss"], host
    # The valid timed allow is kept, with its end, and no entry for the left-out ones.
    assert "listed.test" in exact["allow"]
    assert inner["allow_expires"] == exact["allow_expires"] == {"listed.test": ms(T0 + timedelta(days=1))}
    assert _edge_l1(inner, "listed.test", T0_MS) == ["Allow", "AllowExact"]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
@pytest.mark.parametrize(
    "fields",
    [("wildcard:*.permbase.com",), ("wildcard:permbase.com",)],
    ids=["star", "bare"],
)
async def test_a_wildcard_with_an_end_time_that_does_not_parse_is_left_out_of_the_bundle(
    env, monkeypatch, value, fields
):
    redis, root = env
    # permbase.com has no end time in LIVE_EXPIRY; timedbase.com keeps a live ``*.`` end and gets a bad bare one.
    expiry = {**LIVE_EXPIRY, **{f: value for f in fields}, "wildcard:timedbase.com": value}
    out, d = await _build(monkeypatch, redis, root, "wildcard", expiry=expiry)
    assert not out.get("skipped"), out
    inner = _inner(d)
    table = _suffix_entries(inner)
    for base in ("permbase.com", "timedbase.com"):
        assert base not in table, base
        assert base not in inner["suffix_allow_expires"], base
        assert _edge_l1(inner, f"x.{base}", T0_MS) == ["Miss", "Miss"], base
    # Every valid end is kept as it was.
    assert inner["suffix_allow_expires"] == {
        "mixedbase.com": ms(T0 - timedelta(minutes=5)),
        "sharedcdn.com": ms(T0 + timedelta(hours=2)),
    }
    assert _exact_file(d)["suffix_allow_expires"] == inner["suffix_allow_expires"]
    assert table["sharedcdn.com"] == (VERDICT_ALLOW, CDN_CLASS_TENANT)


@pytest.mark.asyncio
async def test_the_build_publishes_and_its_version_advances(env, monkeypatch):
    """Not round 2's F7 skip: one field that does not parse must not freeze every later publish."""
    redis, root = env
    good, d = await _build(monkeypatch, redis, root, "publish", expiry=LIVE_EXPIRY)
    assert not good.get("skipped"), good
    assert "listed.test" in _exact_file(d)["allow"]
    unreadable = sb.swg_edge_rule_expiry_unreadable_total._value.get()

    redis.hashes[EXPIRY_KEY]["allow:listed.test"] = "garbage"
    bad = await sb.build_edge_policy_snapshot(TENANT)
    assert not bad.get("skipped"), bad
    assert bad["version"] == good["version"] + 1
    assert _current(d)["version"] == good["version"] + 1
    assert "listed.test" not in _exact_file(d)["allow"]
    assert "allow_expires" not in _inner(d)
    assert _edge_l1(_inner(d), "listed.test", T0_MS) == ["Miss", "Miss"]
    assert sb.swg_edge_rule_expiry_unreadable_total._value.get() == unreadable

    # Put right, the allow comes back with its end, in the next version.
    redis.hashes[EXPIRY_KEY]["allow:listed.test"] = LIVE_EXPIRY["allow:listed.test"]
    fixed = await sb.build_edge_policy_snapshot(TENANT)
    assert not fixed.get("skipped"), fixed
    assert fixed["version"] == good["version"] + 2
    assert _inner(d)["allow_expires"] == {"listed.test": ms(T0 + timedelta(days=1))}


@pytest.mark.asyncio
@pytest.mark.parametrize("value", GARBAGE)
async def test_a_block_or_an_override_with_an_end_time_that_does_not_parse_stays(env, monkeypatch, value):
    """Pin (the parent kept them too, by reading the value as no end time): a block stays in the bundle; an override
    stays, so the edge still defers that host to the sidecar, which keeps the override (``is_rule_active``)."""
    redis, root = env
    redis.hashes[OVERRIDES_KEY] = {"over.test": "block"}
    expiry = {**LIVE_EXPIRY, "block:blocked.test": value, "override:over.test": value}
    out, d = await _build(monkeypatch, redis, root, "block", expiry=expiry)
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert "blocked.test" in _exact_file(d)["block"]
    assert _edge_l1(inner, "blocked.test", T0_MS) == ["Block", "BlockExact"]
    assert _edge_l1(inner, "over.test", T0_MS) == ["Miss", "Override"]


@pytest.mark.asyncio
async def test_the_builder_counter_goes_up_once_per_read_per_field_with_one_warning_naming_kind_and_field(
    env, monkeypatch, caplog
):
    redis, root = env
    reads = _expiry_reads(redis)
    redis.sets["allow"] |= {"garbage.test"}
    value = "2026-13-45T99:00:00Z"
    expiry = {**LIVE_EXPIRY, "allow:garbage.test": value, "wildcard:*.permbase.com": value,
              "block:blocked.test": value}
    before = {k: _builder_count(k) for k in rule_expiry.KINDS}
    with caplog.at_level(logging.WARNING, logger=sb.__name__):
        out, _d = await _build(monkeypatch, redis, root, "counter", expiry=expiry)
    assert not out.get("skipped"), out
    n = reads[0]
    assert n >= 3, "domain sets, wildcards, the edge end times"
    assert {k: _builder_count(k) - before[k] for k in rule_expiry.KINDS} == {
        "allow": n, "wildcard": n, "block": n, "override": 0}
    # Round 3b: one warning per field, however many reads the build makes (the counter counts each).
    lines = [r.getMessage() for r in caplog.records if "does not parse" in r.getMessage()]
    assert len(lines) == 3, lines
    assert any("kind=allow" in line and "field=allow:garbage.test" in line for line in lines)
    assert not [line for line in lines if value in line]


@pytest.mark.asyncio
async def test_one_field_that_does_not_parse_keeps_every_valid_end_time(env, monkeypatch):
    redis, root = env
    redis.sets["allow"] |= {"garbage.test"}
    ref, d_ref = await _build(monkeypatch, redis, root, "ref", expiry={**LIVE_EXPIRY, "allow:garbage.test": FUTURE})
    mixed, d = await _build(monkeypatch, redis, root, "mixed",
                            expiry={**LIVE_EXPIRY, "allow:garbage.test": "garbage"})
    assert not ref.get("skipped") and not mixed.get("skipped")
    assert "garbage.test" in _exact_file(d_ref)["allow"] and "garbage.test" not in _exact_file(d)["allow"]
    want = {k: v for k, v in _inner(d_ref)["allow_expires"].items() if k != "garbage.test"}
    assert _inner(d)["allow_expires"] == want == {"listed.test": ms(T0 + timedelta(days=1))}
    assert _inner(d)["suffix_allow_expires"] == _inner(d_ref)["suffix_allow_expires"]
    assert _suffix_entries(_inner(d)) == _suffix_entries(_inner(d_ref))
    # The expiry waiter still wakes for the earliest valid end; a value that does not parse is no future end.
    assert await sb.earliest_future_expires_at(TENANT, now=T0) == T0 + timedelta(hours=1)
    redis.hashes[EXPIRY_KEY] = {"allow:garbage.test": "garbage"}
    assert await sb.earliest_future_expires_at(TENANT, now=T0) is None
