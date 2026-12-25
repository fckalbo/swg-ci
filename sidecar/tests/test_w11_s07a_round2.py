"""W11 s07a round 2 (CTO ruling "W11 M5 s07a ROUND 1 + RULINGS"): a timed wildcard allow ends on the appliance too.

F1: both sidecar callers of the suffix table's allow, the classify suffix branch (``policy/service.py``) and the
CONNECT policy-bypass check (``traffic_scoring.connect_policy_bypass_reason``), read the matched tenant base's own end
time. A tenant base holds only while ``wildcard:*.<base>`` and ``wildcard:<base>`` are both active, as
``rule_expiry.is_rule_active`` reads one: no value is permanent; an end at or before now has ended; unreadable
``swg:rule_expiry`` is not active (``_FAIL_CLOSED_KINDS``), and so is a value that does not parse (round 3,
``test_w11_s07a_round3.py``; this file pinned it as permanent in (c) before). A dedicated suffix is
unchanged. An ended base never falls through to a shorter one: the request goes on to the checks after the suffix
branch, as if the table had no allow for it. Cases (a) to (f) of the brief, on both callers.

F7: an unreadable ``swg:rule_expiry`` on the builder's read for the edge end times skips the build, as the first read
does, before a version is allocated.

F6: the compact snapshot stack-prepare embeds in the Envoy config (``sidecar-helper.py wasm``) carries
``allow_expires`` and ``suffix_allow_expires``, and with no timed entry is what it was, in a fixed key order.
"""

from __future__ import annotations

import base64
import json
from datetime import timedelta
from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry, traffic_scoring
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy import suffix_table
from sidecar.app.edge_policy.suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_TENANT,
    VERDICT_ALLOW,
    compile_suffix_rules,
)
from sidecar.app.edge_policy.suffix_rules import static_suffix_rules
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.util.timezone import utc_now
from sidecar.app.wasm_yaml_compact import compact_policy_bundle_inner
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_ai_pack_wasm_payload import OFF, _helper, _modules, _wasm
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis
from sidecar.tests.test_w11_s05b_bundle_trim import _passthrough, _sidecar_answer
from sidecar.tests.test_w11_s07a_suffix_expiry import (  # noqa: F401  (env is a fixture)
    BASES,
    EXPIRY_KEY,
    LISTS,
    LIVE_EXPIRY,
    T0,
    VERSION_KEY,
    _build,
    _current,
    _inner,
    _outer,
    _raw_suffix_b64,
    env,
)

WILDCARDS_KEY = get_tenant_key("swg:active_wildcard_bases", tenant_id="global")


@pytest.fixture(autouse=True)
def _keep_the_suffix_table(monkeypatch):
    """A build here reloads the process's suffix table; put the one before back afterwards."""
    monkeypatch.setattr(suffix_table, "_loaded", suffix_table._loaded)
    monkeypatch.setattr(suffix_table, "_loaded_version", suffix_table._loaded_version)


def _iso(delta: timedelta) -> str:
    return (utc_now() + delta).replace(microsecond=0).isoformat()


PAST, FUTURE = _iso(timedelta(hours=-1)), _iso(timedelta(hours=1))


def _table(monkeypatch, rules: list[tuple[str, int, int]]) -> None:
    """The sidecar's in-process suffix table (``suffix_table.get_table``) as the last publish left it."""
    raw = base64.standard_b64decode(_raw_suffix_b64(rules))
    monkeypatch.setattr(suffix_table, "_loaded", suffix_table.SuffixTable.from_bytes(raw, version=1))


def _tenant(base: str) -> tuple[str, int, int]:
    return (base, VERDICT_ALLOW, CDN_CLASS_TENANT)


async def _connect_reason(monkeypatch, host: str, *, wildcards=(), expiry: dict[str, str] | None = None,
                          expiry_read_fails: bool = False) -> str | None:
    """``connect_policy_bypass_reason`` for a CONNECT to ``host`` (``log_connect_tunnel_audit`` skips the ML score
    when it names a reason), over a fake Redis holding the active wildcard bases and ``swg:rule_expiry``."""
    fake = FakeRedis()
    fake.hashes[EXPIRY_KEY] = dict(expiry or {})
    fake.sets[WILDCARDS_KEY] = set(wildcards)
    if expiry_read_fails:
        async def broken(*_a, **_k):
            raise ConnectionError("redis gone")

        fake.hmget = broken
        fake.hget = broken
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    set_classifier_facade(classifier)
    return await traffic_scoring.connect_policy_bypass_reason(f"https://{host}:443", "global")


def _not_suffix_allow(decision) -> None:
    """The suffix branch did not allow, and nothing after it did: override lookup (none), then ``UNKNOWN``, which
    sends the request to the threat-feed cache and the classifier."""
    assert decision.hit_type != "suffix_allow", decision
    assert decision.outcome == PolicyOutcome.UNKNOWN, decision


# ---------------------------------------------------------------------------------------------------------
# F1 (a): after the end, with no build since (the round 1 probe, now a test)


@pytest.mark.asyncio
async def test_a_after_the_end_with_no_build_since_classify_is_not_a_suffix_allow(env, monkeypatch) -> None:
    redis, root = env
    end = T0 + timedelta(hours=1)
    out, d = await _build(monkeypatch, redis, root, "probe", expiry={"wildcard:*.timedbase.com": end.isoformat()})
    assert not out.get("skipped"), out
    assert _inner(d)["suffix_allow_expires"] == {"timedbase.com": int(end.timestamp() * 1000)}
    assert suffix_table.lookup_allow("x.timedbase.com") is True  # the table the build left, live until the next one
    expiry = {"wildcard:*.timedbase.com": end.isoformat()}

    monkeypatch.setattr(rule_expiry, "utc_now", lambda: end - timedelta(minutes=1))
    before = await _sidecar_answer(monkeypatch, "x.timedbase.com", wildcards={"timedbase.com"}, expiry=expiry)
    assert (before.hit_type, before.response["cacheable"]) == ("whitelist", False)

    monkeypatch.setattr(rule_expiry, "utc_now", lambda: end + timedelta(minutes=1))
    after = await _sidecar_answer(monkeypatch, "x.timedbase.com", wildcards={"timedbase.com"}, expiry=expiry)
    _not_suffix_allow(after)
    # With the base already out of the active set (the sweep ran, the table is still the old one): the same.
    gone = await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry)
    _not_suffix_allow(gone)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "expiry",
    [
        {"wildcard:*.timedbase.com": PAST},
        {"wildcard:timedbase.com": PAST},
        # Both forms: the one that ended counts (the builder writes the earlier end to the edge, F3).
        {"wildcard:*.timedbase.com": FUTURE, "wildcard:timedbase.com": PAST},
        {"wildcard:*.timedbase.com": PAST, "wildcard:timedbase.com": FUTURE},
    ],
    ids=["star-ended", "bare-ended", "bare-ended-star-live", "star-ended-bare-live"],
)
async def test_a_an_ended_tenant_base_is_not_a_suffix_allow(monkeypatch, expiry) -> None:
    _table(monkeypatch, [_tenant("timedbase.com")])
    _not_suffix_allow(await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry))
    assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry) is None


@pytest.mark.asyncio
async def test_a_after_the_end_with_no_build_since_connect_has_no_bypass(env, monkeypatch) -> None:
    redis, root = env
    end = T0 + timedelta(hours=1)
    out, _d = await _build(monkeypatch, redis, root, "probe-connect",
                           expiry={"wildcard:*.timedbase.com": end.isoformat()})
    assert not out.get("skipped"), out
    expiry = {"wildcard:*.timedbase.com": end.isoformat()}
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: end - timedelta(minutes=1))
    assert await _connect_reason(monkeypatch, "x.timedbase.com", wildcards={"timedbase.com"}, expiry=expiry) \
        == "whitelist"
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: end + timedelta(minutes=1))
    assert await _connect_reason(monkeypatch, "x.timedbase.com", wildcards={"timedbase.com"}, expiry=expiry) is None
    assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry) is None


# ---------------------------------------------------------------------------------------------------------
# F1 (b) to (f)


@pytest.mark.asyncio
async def test_b_an_unreadable_rule_expiry_is_not_a_suffix_allow(monkeypatch) -> None:
    _table(monkeypatch, [_tenant("timedbase.com")])
    expiry = {"wildcard:*.timedbase.com": FUTURE}
    _not_suffix_allow(await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry, expiry_read_fails=True))
    assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry, expiry_read_fails=True) is None


@pytest.mark.asyncio
async def test_b_an_open_redis_breaker_is_not_a_suffix_allow(monkeypatch) -> None:
    from sidecar.circuit_breaker import CIRCUIT_OPEN

    from sidecar.app.policy import repository

    _table(monkeypatch, [_tenant("timedbase.com")])
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=CIRCUIT_OPEN))
    set_classifier_facade(classifier)
    match = suffix_table.lookup_allow_match("x.timedbase.com")
    assert (match.suffix, match.cdn_class) == ("timedbase.com", CDN_CLASS_TENANT)
    assert await repository.tenant_suffix_allow_state("x.timedbase.com", "timedbase.com", tenant_id="global") \
        == (False, True)


@pytest.mark.asyncio
async def test_c_before_the_end_it_is_a_suffix_allow_for_this_request_only(monkeypatch) -> None:
    _table(monkeypatch, [_tenant("timedbase.com")])
    # Round 3: a value that does not parse is no longer here (it was "permanent but timed"); it is not active
    # (test_w11_s07a_round3.py).
    for expiry in ({"wildcard:*.timedbase.com": FUTURE}, {"wildcard:timedbase.com": FUTURE},
                   {"wildcard:*.timedbase.com": FUTURE, "wildcard:timedbase.com": FUTURE}):
        decision = await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry)
        assert (decision.hit_type, decision.response["verdict"], decision.response["cacheable"]) == (
            "suffix_allow", "allow", False), expiry
        assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry) == "suffix_allow", expiry


@pytest.mark.asyncio
async def test_d_an_untimed_base_is_a_suffix_allow_as_today(monkeypatch) -> None:
    _table(monkeypatch, [_tenant("timedbase.com")])
    # An end time on another base, or on an exact allow of the host, is not this base's.
    for expiry in ({}, {"wildcard:*.otherbase.com": PAST}, {"allow:x.timedbase.com": PAST}):
        decision = await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry)
        assert decision.hit_type == "suffix_allow" and "cacheable" not in decision.response, expiry
        assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry) == "suffix_allow", expiry


@pytest.mark.asyncio
async def test_e_a_dedicated_suffix_is_unchanged_by_an_ended_shorter_tenant_base(monkeypatch) -> None:
    _table(monkeypatch, [("dedicated.example.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED), _tenant("example.com")])
    host = "x.dedicated.example.com"
    expiry = {"wildcard:*.example.com": PAST, "wildcard:example.com": PAST}
    decision = await _sidecar_answer(monkeypatch, host, expiry=expiry)
    # As before: the allow stands; a timed wildcard on a parent keeps it out of the edge cache.
    assert (decision.hit_type, decision.response["cacheable"]) == ("suffix_allow", False)
    assert await _connect_reason(monkeypatch, host, expiry=expiry) == "suffix_allow"
    # Even unreadable: a dedicated suffix reads no end time (the cache marking is per request, as before).
    decision = await _sidecar_answer(monkeypatch, host, expiry=expiry, expiry_read_fails=True)
    assert (decision.hit_type, decision.response["cacheable"]) == ("suffix_allow", False)
    assert await _connect_reason(monkeypatch, host, expiry=expiry, expiry_read_fails=True) == "suffix_allow"
    # The shorter tenant base itself has ended.
    _not_suffix_allow(await _sidecar_answer(monkeypatch, "y.example.com", expiry=expiry))


@pytest.mark.asyncio
async def test_f_an_ended_longer_base_under_an_untimed_shorter_one(monkeypatch) -> None:
    """``*.b.example.com`` has ended, ``*.example.com`` is untimed.

    As the builder compiles them, the suffix table holds ``example.com`` only: the PSL guard drops ``b.example.com``
    (not a registrable domain). The whitelist check, which runs before the suffix branch on both callers, reads
    every parent: ``*.example.com`` is a live wildcard, so the answer is ``whitelist``, for this request only (a
    parent's wildcard has an end time). That is the shorter base's own allow, not a fall-through.

    A table that does hold both (the builder never writes one) matches ``b.example.com``, which has ended: the suffix
    branch does not fall back to ``example.com``; the next check decides (no override: ``UNKNOWN``).
    """
    host = "x.b.example.com"
    expiry = {"wildcard:*.b.example.com": PAST}
    compiled, _meta = compile_suffix_rules(static_suffix_rules({"b.example.com", "example.com"}))
    monkeypatch.setattr(suffix_table, "_loaded", suffix_table.SuffixTable.from_bytes(compiled, version=1))
    assert suffix_table.lookup_allow_match(host).suffix == "example.com"
    wildcards = {"b.example.com", "example.com"}
    decision = await _sidecar_answer(monkeypatch, host, wildcards=wildcards, expiry=expiry)
    assert (decision.hit_type, decision.response["cacheable"]) == ("whitelist", False)
    assert await _connect_reason(monkeypatch, host, wildcards=wildcards, expiry=expiry) == "whitelist"

    _table(monkeypatch, [_tenant("b.example.com"), _tenant("example.com")])
    assert suffix_table.lookup_allow_match(host).suffix == "b.example.com"
    _not_suffix_allow(await _sidecar_answer(monkeypatch, host, expiry=expiry))
    assert await _connect_reason(monkeypatch, host, expiry=expiry) is None
    # The shorter base still answers its own hosts.
    decision = await _sidecar_answer(monkeypatch, "y.example.com", expiry=expiry)
    assert decision.hit_type == "suffix_allow"


@pytest.mark.asyncio
async def test_the_tenant_check_costs_one_rule_expiry_read(monkeypatch) -> None:
    """The classify suffix branch reads ``swg:rule_expiry`` once for a tenant hit (the end time and the cache marking
    from one HMGET; before, the marking alone was one HMGET), the CONNECT check once, a dedicated hit as before."""
    _table(monkeypatch, [_tenant("timedbase.com"), ("dedicatedcdn.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)])
    calls: list[tuple] = []
    real = FakeRedis.hmget

    async def counted(self, key, fields, *more):
        calls.append((key, tuple(fields) if not isinstance(fields, str) else (fields, *more)))
        return await real(self, key, fields, *more)

    monkeypatch.setattr(FakeRedis, "hmget", counted)
    monkeypatch.setattr(FakeRedis, "hget", AsyncMock(side_effect=AssertionError("one HMGET, no HGET")))
    expiry = {"wildcard:*.timedbase.com": FUTURE}
    assert (await _sidecar_answer(monkeypatch, "x.timedbase.com", expiry=expiry)).hit_type == "suffix_allow"
    assert len(calls) == 1 and calls[0][0] == EXPIRY_KEY
    assert set(calls[0][1]) == {"wildcard:*.timedbase.com", "wildcard:timedbase.com"}
    calls.clear()
    assert await _connect_reason(monkeypatch, "x.timedbase.com", expiry=expiry) == "suffix_allow"
    assert len(calls) == 1
    calls.clear()
    assert (await _sidecar_answer(monkeypatch, "x.dedicatedcdn.com")).hit_type == "suffix_allow"
    assert len(calls) == 1  # the cache marking, as before
    calls.clear()
    assert await _connect_reason(monkeypatch, "x.dedicatedcdn.com") == "suffix_allow"
    assert calls == []


def test_lookup_allow_match_names_the_base_and_lookup_allow_is_as_before(monkeypatch) -> None:
    _table(monkeypatch, [_tenant("example.com"), _tenant("a.example.com"),
                         ("dedicatedcdn.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED), ("sharedcdn.com", VERDICT_ALLOW, 2),
                         ("blocked.example", 1, CDN_CLASS_DEDICATED)])
    m = suffix_table.lookup_allow_match("X.A.Example.com")
    assert (m.suffix, m.cdn_class, m.verdict) == ("a.example.com", CDN_CLASS_TENANT, VERDICT_ALLOW)
    assert suffix_table.lookup_allow_match("x.example.com").suffix == "example.com"
    assert suffix_table.lookup_allow_match("x.dedicatedcdn.com").cdn_class == CDN_CLASS_DEDICATED
    for host in ("x.sharedcdn.com", "x.blocked.example", "example.com", "unlisted.test"):
        assert suffix_table.lookup_allow_match(host) is None, host
        assert suffix_table.lookup_allow(host) is False, host
    assert suffix_table.lookup_allow("x.a.example.com") is True


# ---------------------------------------------------------------------------------------------------------
# F7: the builder's read for the edge end times


class _LastExpiryReadFails(OverrideAwareRedis):
    """``swg:rule_expiry`` HGETALL number ``fail_at`` (counted over the whole test) raises."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.expiry_reads = 0
        self.fail_at: int | None = None

    async def hgetall(self, key):
        if "rule_expiry" in str(key):
            self.expiry_reads += 1
            if self.expiry_reads == self.fail_at:
                raise ConnectionError("redis rule_expiry hash unreachable")
        return await super().hgetall(key)


@pytest.mark.asyncio
@pytest.mark.parametrize("bases", [set(), BASES], ids=["no-wildcards", "wildcards"])
async def test_an_unreadable_end_time_read_skips_the_build_and_burns_no_version(env, monkeypatch, caplog, bases):
    _redis, root = env
    redis = _LastExpiryReadFails(allow=LISTS["allow"], block=LISTS["block"], wildcards=bases)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    good, d = await _build(monkeypatch, redis, root, "f7", expiry=LIVE_EXPIRY)
    assert not good.get("skipped"), good
    reads_per_build = redis.expiry_reads
    assert _inner(d)["allow_expires"], "the good build carries the timed exact allow"
    before = {name: (d / name).read_bytes() for name in ("current.json", "wasm_plugin_config.json")}
    version_counter = redis.kv.get(VERSION_KEY)

    # A change, then a build whose last rule_expiry read (the edge end times) fails.
    redis.sets["allow"].add("new.test")
    redis.fail_at = redis.expiry_reads + reads_per_build
    unreadable = sb.swg_edge_rule_expiry_unreadable_total._value.get()
    with caplog.at_level("ERROR"):
        skipped = await sb.build_edge_policy_snapshot("global")
    assert redis.expiry_reads == redis.fail_at, "the failing read is the build's last rule_expiry read"
    assert {k: skipped.get(k) for k in ("skipped", "reason", "previous_version")} == {
        "skipped": True, "reason": "rule_expiry_unreadable", "previous_version": good["version"]}, skipped
    assert "unreachable" in skipped["error"]
    assert sb.swg_edge_rule_expiry_unreadable_total._value.get() == unreadable + 1
    assert "Could not load rule expiry" in caplog.text and "rule_expiry unreadable for the edge end times" in caplog.text
    # Nothing moved: no new version, no built_at heartbeat, the same plugin config; no version number burnt.
    assert {name: (d / name).read_bytes() for name in before} == before
    assert redis.kv.get(VERSION_KEY) == version_counter
    assert not list(d.glob(f"global-v{int(version_counter or 0) + 1}*"))

    # The next good build publishes the change with its end times.
    redis.fail_at = None
    after = await sb.build_edge_policy_snapshot("global")
    assert not after.get("skipped"), after
    assert after["version"] == good["version"] + 1
    assert _inner(d)["allow_expires"] == _inner_of(before["wasm_plugin_config.json"])["allow_expires"]
    assert "new.test" in json.loads((d / _current(d)["files"]["exact"]).read_text(encoding="utf-8"))["allow"]


def _inner_of(outer_bytes: bytes) -> dict:
    return json.loads(json.loads(outer_bytes)["policy_bundle"])


# ---------------------------------------------------------------------------------------------------------
# F6: the stack-prepare snapshot

# ``_COMPACT_INNER_KEYS`` at ef2d016e0.
OLD_COMPACT_KEYS = ("version", "suffix_b64", "allow_bloom_b64", "block_bloom_b64", "bloom_bits", "bloom_hashes")


def _old_compact_bytes(inner: dict) -> str:
    """What the ef2d016e0 compactor kept, in the bundle's own order (the compact keys, then the small exacts)."""
    out = {k: v for k, v in inner.items() if k in OLD_COMPACT_KEYS}
    for key in ("allow_exact_b64", "block_exact_b64"):
        if isinstance(inner.get(key), str) and inner[key]:
            out[key] = inner[key]
    return json.dumps(out, separators=(",", ":"))


@pytest.mark.asyncio
async def test_the_stack_prepare_snapshot_carries_both_end_time_maps(env, monkeypatch, capsys) -> None:
    redis, root = env
    out, d = await _build(monkeypatch, redis, root, "f6-timed", expiry=LIVE_EXPIRY)
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert inner["allow_expires"] and inner["suffix_allow_expires"]
    _modules(monkeypatch, "lite", "core")
    helper = _helper(monkeypatch, {**_outer(d), "ai_guard": OFF})
    embedded = json.loads(_wasm(helper, capsys)["policy_bundle"])
    assert embedded["allow_expires"] == inner["allow_expires"]
    assert embedded["suffix_allow_expires"] == inner["suffix_allow_expires"]
    assert embedded["suffix_b64"] == inner["suffix_b64"]


@pytest.mark.asyncio
async def test_with_no_timed_entry_the_stack_prepare_snapshot_is_what_it_was(env, monkeypatch, capsys) -> None:
    redis, root = env
    redis.sets["wildcards"] = {"permbase.com"}
    out, d = await _build(monkeypatch, redis, root, "f6-untimed", expiry={})
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert "allow_expires" not in inner and "suffix_allow_expires" not in inner
    _modules(monkeypatch, "lite", "core")
    helper = _helper(monkeypatch, {**_outer(d), "ai_guard": OFF})
    embedded = _wasm(helper, capsys)["policy_bundle"]
    assert "allow_expires" not in json.loads(embedded) and "suffix_allow_expires" not in json.loads(embedded)
    # The same keys and values as before, byte for byte, in the bundle's own order: the compactor no longer walks a
    # set, whose order moved with the hash seed and with the number of keys in it.
    assert embedded == _old_compact_bytes(inner)
    assert list(compact_policy_bundle_inner(inner)) == [k for k in inner if k in OLD_COMPACT_KEYS] + [
        k for k in ("allow_exact_b64", "block_exact_b64") if inner.get(k)]
