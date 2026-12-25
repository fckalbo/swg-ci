"""W11 s05b (CTO ruling W11 S5 round 2, F4): an edge bundle over the Wasm fetch limit leaves allows out, never a block.

The builder measures the bundle as F5 does (``wasm_bundle.served_bundle_bytes``). Over ``MAX_BUNDLE_FETCH_BODY`` it
leaves allow-side entries out until it fits: exact allows without an end time first, then timed allows
(``allow_expires`` with their hosts; round 3, CTO Q2), each class in descending ``sha256(host)`` order; the allow
bloom is rebuilt from the allows it keeps. Block
exact, block bloom, the suffix table, overrides and the whole scoped set are never left out: when they alone are over
the limit, the build is refused as F5 refuses it. Every trim is visible: ``swg_edge_bundle_trimmed_total``,
``swg_edge_bundle_trimmed_allows``, the inbox item ``edge.bundle_trimmed`` and ``bundle_trimmed_allows`` on the
gateway row of ``applied.py``.

The lists are the s5 measurement at 1/50 scale (2 000 allows, half of them in the exact list, 2 000 blocks, a
scoped set of 100 exact hosts, 100 suffixes and 100 fallbacks). Scenarios A and B are the s5 ratios: the bundle at
100.3 % and 139.4 % of the limit, B with every allow timed. Scenario M (round 3) times every second allow, so both
classes are there and the order between them shows. ``W11_S05_MEASURE_BUNDLE=1`` runs the same checks through the
real builder at every configured cap.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import itertools
import json
import logging
import os
import random
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import applied as applied_mod
from sidecar.app.edge_policy import scoped_set as ss
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy import wasm_bundle
from sidecar.app.edge_policy.bloom import BloomFilter
from sidecar.app.edge_policy.suffix_compiler import compile_exact_domains
from sidecar.app.notifications import inbox
from sidecar.app.notifications import preferences
from sidecar.app.notifications import producers
from sidecar.app.policy import repository
from sidecar.app.util.timezone import utc_now
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis
from sidecar.tests.test_notifications_inbox import FakeColl, _match
from sidecar.tests.test_pf23_override_suffix_roundtrip import rust_lookup_l1
from sidecar.tests.test_w11_s05_scoped_set import _decode_exact, _provide

N = 2000
EXACT_MAX = 1000
# Large enough that no host of these tests is a false positive of either bloom (about 1e-9 each).
BLOOM_BITS = 1 << 18
UNLIMITED = 1 << 40
ALLOW_FIELDS = frozenset({"allow_exact_b64", "allow_bloom_b64", "allow_expires"})
BLOCK_SIDE_FIELDS = ("block_exact_b64", "block_bloom_b64", "suffix_b64")
SCOPED_FIELDS = ("scoped_exact_b64", "scoped_suffix", "scoped_fallback", "scoped_rev")
# (name, the reference's share of the limit, which allows are timed: False none, True all, "half" every second one).
# M's limit is not a share: it is the size with every allow without an end time and half the timed ones left out.
SCENARIOS = [("A", 1.003, False), ("B", 1.394, True), ("M", None, "half")]
VERSION_KEY = f"{sb._VERSION_COUNTER_PREFIX}global"
EXPIRY_KEY = get_tenant_key("swg:rule_expiry", tenant_id="global")


def _names(prefix: str, n: int, start: int = 0) -> list[str]:
    # 24 bytes each, as the s5 measurement's names.
    return [f"{prefix}{i:06d}.example-site.com" for i in range(start, start + n)]


ALLOWS = _names("a", N)
BLOCKS = _names("b", N)
_SCOPED_EXACT = frozenset(f"app{i:03d}.portal-example.com" for i in range(50))
SCOPED = ss.ScopedSet(
    exact_hosts=_SCOPED_EXACT,
    suffixes=frozenset(f"team{i:03d}.corp-example.com" for i in range(100)),
    fallback={h: "allow" if i % 2 else "block"
              for i, h in enumerate(sorted(_SCOPED_EXACT | {f"www.{h}" for h in _SCOPED_EXACT}))},
    rev=2**31,
)


class TrimRedis(OverrideAwareRedis):
    """The builder's fake Redis, plus the two reads the sidecar's own allow-list check makes."""

    async def sismember(self, key, member):
        return member in self._set_for(key)

    async def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    async def hmget(self, key, fields, *more):
        names = [fields, *more] if isinstance(fields, str) else [*fields, *more]
        return [self.hashes.get(key, {}).get(f) for f in names]


def _time_allows(redis: TrimRedis, names, *, days: int = 365) -> None:
    """Every name gets the same future end time (``swg:rule_expiry``), so every timed entry has the same size."""
    when = (utc_now() + timedelta(days=days)).replace(microsecond=0).isoformat()
    redis.hashes.setdefault(EXPIRY_KEY, {}).update({f"allow:{n}": when for n in names})


@pytest.fixture
def trim_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "live"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", EXACT_MAX)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100_000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", BLOOM_BITS)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 7)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    # The expiry waiter is not under test here (and would outlive the test loop).
    monkeypatch.setattr(sb, "arm_edge_expiry_rebuild", lambda tenant_id="global": None)
    redis = TrimRedis(allow=ALLOWS, block=BLOCKS)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _provide(monkeypatch, SCOPED)
    return redis, tmp_path


async def _build(monkeypatch, redis: TrimRedis, root: Path, name: str, limit: int = UNLIMITED):
    """One build into a fresh folder at version 1, so two builds of one input compare byte for byte."""
    out_dir = root / name
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(out_dir))
    redis.kv.pop(VERSION_KEY, None)
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", limit)
    return await sb.build_edge_policy_snapshot("global"), out_dir


def _outer(policy_dir: Path) -> dict:
    return json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))


def _inner(policy_dir: Path) -> dict:
    return json.loads(_outer(policy_dir)["policy_bundle"])


def _current(policy_dir: Path) -> dict:
    return json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))


def _served(inner: dict) -> int:
    return wasm_bundle.served_bundle_bytes(inner)


def _sha(host: str) -> bytes:
    return hashlib.sha256(host.encode("utf-8")).digest()


async def _scenario(monkeypatch, redis, root: Path, ratio: float, timed: bool, tag: str = ""):
    """Reference build (no limit), then the same input at a limit the reference is ``ratio`` of."""
    if timed == "half":
        _time_allows(redis, sorted(redis.sets["allow"])[1::2])
    elif timed:
        _time_allows(redis, sorted(redis.sets["allow"]))
    ref_out, ref_dir = await _build(monkeypatch, redis, root, f"ref{tag}")
    assert not ref_out.get("skipped"), ref_out
    ref = _inner(ref_dir)
    if timed == "half":
        limit = _m_limit(ref)
    else:
        limit = round(_served(ref) / ratio)
        assert round(_served(ref) / limit, 3) == ratio
    out, trim_dir = await _build(monkeypatch, redis, root, f"trim{tag}", limit)
    return ref, out, trim_dir, limit


def _served_leaving_out(ref: dict, units) -> int:
    """The real served size of ``ref`` with these trim units left out (the allow bloom keeps its length)."""
    names = {n for u in units for n in u.names}
    keys = {k for u in units for k in u.keys}
    cand = dict(ref)
    exact_bytes, _ = compile_exact_domains([h for h in _decode_exact(ref["allow_exact_b64"]) if h not in names])
    cand["allow_exact_b64"] = base64.standard_b64encode(exact_bytes).decode("ascii")
    kept = {h: v for h, v in (ref.get("allow_expires") or {}).items() if h not in keys}
    if kept:
        cand["allow_expires"] = kept
    else:
        cand.pop("allow_expires", None)
    return _served(cand)


def _m_limit(ref: dict) -> int:
    """Scenario M's limit: the size with every exact allow without an end time and the first half of the timed ones
    (by class, whatever order the code under test uses) left out, so the cut is half way into the timed class."""
    units = _bt().trim_order(exact_allow=_decode_exact(ref["allow_exact_b64"]), allow_bloom_domains=ALLOWS,
                             allow_expires=ref.get("allow_expires") or {})
    exact = [u for u in units if u.kind == "exact"]
    timed = [u for u in units if u.kind == "timed"]
    timed.sort(key=lambda u: _sha(u.host), reverse=True)
    exact.sort(key=lambda u: _sha(u.host), reverse=True)
    return _served_leaving_out(ref, exact + timed[: len(timed) // 2])


def _dropped(ref: dict, trimmed: dict) -> tuple[set[str], set[str]]:
    """(timed allows left out, exact allows left out) between two bundles of one input."""
    timed = set(ref.get("allow_expires") or {}) - set(trimmed.get("allow_expires") or {})
    exact = set(_decode_exact(ref["allow_exact_b64"])) - set(_decode_exact(trimmed["allow_exact_b64"]))
    return timed, exact


def _bt():
    from sidecar.app.edge_policy import bundle_trim

    return bundle_trim


# ---------------------------------------------------------------------------------------------------------
# The rule


@pytest.mark.asyncio
async def test_a_bundle_within_the_limit_is_published_whole(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    counter = sb.swg_edge_bundle_trimmed_total._value.get()
    out, d = await _build(monkeypatch, redis, root, "whole")
    assert not out.get("skipped"), out
    assert _current(d)["bundle_trim"] == {"allows": 0, "timed": 0, "exact": 0}
    assert _decode_exact(_inner(d)["allow_exact_b64"]) == ALLOWS[:EXACT_MAX]
    assert sb.swg_edge_bundle_trimmed_total._value.get() == counter
    assert sb.swg_edge_bundle_trimmed_allows._value.get() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", SCENARIOS)
async def test_a_trimmed_bundle_never_loses_a_block_or_a_scoped_entry(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    redis, root = trim_env
    ref, out, d, limit = await _scenario(monkeypatch, redis, root, ratio, timed)
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert _served(inner) <= limit < _served(ref)
    # Everything but the three allow fields is the reference's, byte for byte (same version: both are v1).
    for key in (set(ref) | set(inner)) - ALLOW_FIELDS:
        assert inner.get(key) == ref.get(key), key
    for key in (*BLOCK_SIDE_FIELDS, *SCOPED_FIELDS):
        assert inner.get(key) is not None, key
    assert _decode_exact(inner["block_exact_b64"]) == BLOCKS[:EXACT_MAX]
    trim = _current(d)["bundle_trim"]
    left_timed, left_exact = _dropped(ref, inner)
    assert trim["allows"] == trim["timed"] + trim["exact"] > 0
    if scenario == "A":
        # 0.3 % over: a few exact allows, no timed one (there are none).
        assert (trim["timed"], len(left_timed)) == (0, 0)
        assert trim["exact"] == len(left_exact) > 0
    elif scenario == "B":
        # 39.4 % over, every allow timed: there is no allow without an end time, so only timed allows go.
        assert trim["timed"] == len(left_timed) > 0 and trim["exact"] == 0
        assert left_exact <= left_timed
    else:
        # Round 3: allows without an end time go first. Every one of them is out before a timed one goes, and the
        # cut is inside the timed class.
        untimed_exact = set(_decode_exact(ref["allow_exact_b64"])) - set(ref["allow_expires"])
        assert untimed_exact and untimed_exact <= left_exact
        assert trim["exact"] == len(untimed_exact)
        assert 0 < trim["timed"] == len(left_timed) < len(ref["allow_expires"])
    assert trim["untrimmed_bytes"] == _served(ref)


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", SCENARIOS)
async def test_the_cut_is_the_shortest_prefix_of_the_sha256_order_that_fits(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    redis, root = trim_env
    ref, _out, d, limit = await _scenario(monkeypatch, redis, root, ratio, timed)
    inner = _inner(d)
    expires = ref.get("allow_expires") or {}
    units = _bt().trim_order(
        exact_allow=_decode_exact(ref["allow_exact_b64"]), allow_bloom_domains=ALLOWS, allow_expires=expires
    )
    timed_units = [u for u in units if u.kind == "timed"]
    exact_units = [u for u in units if u.kind == "exact"]
    # Round 3: allows without an end time first, then timed ones.
    assert units == exact_units + timed_units
    for cls in (timed_units, exact_units):
        assert [_sha(u.host) for u in cls] == sorted((_sha(u.host) for u in cls), reverse=True)
    n = _current(d)["bundle_trim"]["allows"]
    left_timed, left_exact = _dropped(ref, inner)
    gone = units[:n]
    assert {u.host for u in gone if u.kind == "timed"} == left_timed
    assert {name for u in gone for name in u.names} & set(_decode_exact(ref["allow_exact_b64"])) == left_exact

    # One entry fewer left out would not fit: the real served size of that bundle is over the limit.
    def served_without(k: int) -> int:
        names = {name for u in units[:k] for name in u.names}
        keys = {u.host for u in units[:k] if u.kind == "timed"}
        cand = dict(ref)
        exact_bytes, _ = compile_exact_domains([h for h in _decode_exact(ref["allow_exact_b64"]) if h not in names])
        cand["allow_exact_b64"] = base64.standard_b64encode(exact_bytes).decode("ascii")
        kept = {h: v for h, v in expires.items() if h not in keys}
        if kept:
            cand["allow_expires"] = kept
        else:
            cand.pop("allow_expires", None)
        return _served(cand)

    assert served_without(n) == _served(inner) <= limit
    assert served_without(n - 1) > limit


@pytest.mark.asyncio
async def test_blocks_and_the_scoped_set_alone_over_the_limit_are_refused(trim_env, monkeypatch, caplog) -> None:
    redis, root = trim_env
    # The floor: the same blocks and scoped set with no allow at all.
    redis.sets["allow"] = set()
    floor_out, floor_dir = await _build(monkeypatch, redis, root, "floor")
    assert not floor_out.get("skipped"), floor_out
    floor_inner = _inner(floor_dir)
    floor = _served(floor_inner)
    redis.sets["allow"] = set(ALLOWS)
    _time_allows(redis, ALLOWS)
    over = sb.swg_edge_bundle_over_limit_total._value.get()
    trimmed = sb.swg_edge_bundle_trimmed_total._value.get()
    with caplog.at_level("ERROR"):
        out, d = await _build(monkeypatch, redis, root, "over", floor - 1)
    assert out.get("skipped") is True and out.get("reason") == "bundle_over_limit", out
    assert out["floor_bytes"] == floor and out["limit_bytes"] == floor - 1
    assert not (d / "current.json").exists() and not (d / "wasm_plugin_config.json").exists()
    assert sb.swg_edge_bundle_over_limit_total._value.get() == over + 1
    assert sb.swg_edge_bundle_trimmed_total._value.get() == trimmed
    assert "bundle_over_limit" in caplog.text and "every allow entry left out" in caplog.text

    # At exactly the floor it is published with every allow-side entry left out, and nothing timed is carried.
    out, d = await _build(monkeypatch, redis, root, "edge", floor)
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert inner == floor_inner
    assert "allow_expires" not in inner and _decode_exact(inner["allow_exact_b64"]) == []
    trim = _current(d)["bundle_trim"]
    assert {k: trim[k] for k in ("allows", "timed", "exact")} == {"allows": N, "timed": N, "exact": 0}
    assert trim["untrimmed_bytes"] > floor


@pytest.mark.asyncio
async def test_a_bundle_whose_size_cannot_be_measured_is_never_published(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    ref_out, ref_dir = await _build(monkeypatch, redis, root, "ref")
    limit = round(_served(_inner(ref_dir)) / 1.003)
    real = wasm_bundle.served_bundle_bytes
    calls: list[int] = []

    def first_only(inner):
        calls.append(1)
        if len(calls) > 1:
            raise RuntimeError("cannot measure")
        return real(inner)

    # The untrimmed bundle measures; the trimmed one cannot: nothing is published, the error is not swallowed.
    monkeypatch.setattr(wasm_bundle, "served_bundle_bytes", first_only)
    with pytest.raises(RuntimeError, match="cannot measure"):
        await _build(monkeypatch, redis, root, "unmeasured", limit)
    assert len(calls) >= 2
    assert not (root / "unmeasured" / "current.json").exists()
    assert not (root / "unmeasured" / "wasm_plugin_config.json").exists()


# ---------------------------------------------------------------------------------------------------------
# Byte-stable, and the bloom agrees with what is kept


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", SCENARIOS)
async def test_the_same_input_gives_the_same_bundle_byte_for_byte(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    redis, root = trim_env
    _ref, _out, d1, limit = await _scenario(monkeypatch, redis, root, ratio, timed)
    _out2, d2 = await _build(monkeypatch, redis, root, "again", limit)
    assert _outer(d1)["policy_bundle"] == _outer(d2)["policy_bundle"]
    assert _current(d1)["bundle_trim"] == _current(d2)["bundle_trim"]
    assert _current(d1)["bundle_trim"]["allows"] > 0


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", SCENARIOS)
async def test_one_added_allow_moves_the_cut_by_at_most_one_entry(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    """At most one entry when the added name is no longer than the entry at the cut (here every name has the same
    length). A longer added name can push out more than one shorter entry, by the bytes it adds; the cut is then
    still the shortest prefix of the order that fits."""
    redis, root = trim_env
    # Every allow in the exact list, so adding one cannot push another out of it (that is the exact cap, not the trim).
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10 * N)
    ref, _out, d, limit = await _scenario(monkeypatch, redis, root, ratio, timed)

    def left_out(inner: dict) -> set[str]:
        left_timed, left_exact = _dropped(ref, inner)
        return left_timed if timed else left_exact

    base = left_out(_inner(d))
    assert base
    cut = min(base, key=_sha)  # the last entry left out (descending sha256)
    extra = _names("c", 400)
    before = [h for h in extra if _sha(h) > _sha(cut)][:3]
    after = [h for h in extra if _sha(h) < _sha(cut)][:3]
    assert len(before) == len(after) == 3
    for i, host in enumerate(before + after):
        redis.sets["allow"].add(host)
        if timed:
            _time_allows(redis, [host])
        out, d1 = await _build(monkeypatch, redis, root, f"plus{i}", limit)
        assert not out.get("skipped"), out
        inner = _inner(d1)
        if timed:
            now = (set(ref.get("allow_expires") or {}) | {host}) - set(inner.get("allow_expires") or {})
        else:
            now = (set(_decode_exact(ref["allow_exact_b64"])) | {host}) - set(_decode_exact(inner["allow_exact_b64"]))
        assert len((now - {host}) ^ base) <= 1, (host, sorted((now - {host}) ^ base))
        if host in before:
            # Before the cut: the added allow is the one left out; everything else stays as it was.
            assert host in now and now - {host} == base
        redis.sets["allow"].discard(host)
        redis.hashes.get(EXPIRY_KEY, {}).pop(f"allow:{host}", None)


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", SCENARIOS)
async def test_the_allow_bloom_is_rebuilt_from_the_kept_allows(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    redis, root = trim_env
    ref, _out, d, _limit = await _scenario(monkeypatch, redis, root, ratio, timed)
    inner = _inner(d)
    left_timed, left_exact = _dropped(ref, inner)
    gone = left_timed | left_exact
    assert gone
    expected = BloomFilter(size_bits=BLOOM_BITS, num_hashes=7)
    expected.add_many(h for h in ALLOWS if h not in gone)
    raw = base64.standard_b64decode(inner["allow_bloom_b64"])
    assert raw == expected.to_bytes()
    assert raw != base64.standard_b64decode(ref["allow_bloom_b64"])
    kept_exact = _decode_exact(inner["allow_exact_b64"])
    assert set(kept_exact) == set(_decode_exact(ref["allow_exact_b64"])) - gone
    assert all(expected.might_contain(h) for h in kept_exact)
    assert set(inner.get("allow_expires") or {}) == set(ref.get("allow_expires") or {}) - gone


# ---------------------------------------------------------------------------------------------------------
# Through the request path: a trimmed allow reaches the sidecar and the sidecar allows it


def _edge_plan(l1: tuple[str, str], *, enforce: bool = True, l2: str | None = None) -> str:
    """``plan_plain_request`` (my-wasm-filter/src/request_plan.rs:184) for a plain GET on an allowed port, not
    scoped, not SaaS RBI: an L1 block with enforce off is answered at the edge (:237), an L1 allow with enforce on
    (:240), then a cached L2 verdict (:257-259), else the sidecar is asked (``Classify``, :280)."""
    verdict = l1[0]
    if verdict == "Block" and not enforce:
        return "l1_block"
    if verdict == "Allow" and enforce:
        return "l1_allow"
    if l2 == "block":
        return "l2_block"
    if l2 == "allow" and enforce:
        return "l2_allow"
    return "classify"


def _apply_sidecar(plan: str, answer: dict) -> str:
    """The filter applies the sidecar's verdict for a ``Classify`` plan (lib.rs ``apply_classify_verdict``)."""
    if plan != "classify":
        return plan
    return "allowed_by_sidecar" if answer.get("verdict") == "allow" else "blocked_by_sidecar"


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", SCENARIOS)
async def test_a_trimmed_allow_reaches_the_sidecar_and_the_sidecar_allows_it(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    redis, root = trim_env
    ref, _out, d, _limit = await _scenario(monkeypatch, redis, root, ratio, timed)
    left_timed, left_exact = _dropped(ref, _inner(d))
    gone = sorted(left_timed | left_exact)
    assert gone

    async def passthrough(fn, *args, **kwargs):
        return await fn(*args, **kwargs)

    monkeypatch.setattr(classifier, "_redis_call", passthrough)
    ref_dir = root / "ref"
    for host in gone:
        # Before the trim the edge allowed it on its own; after it, the host is on no edge list.
        assert rust_lookup_l1(ref_dir, host)[0] == "Allow", host
        assert rust_lookup_l1(d, host) == ("Miss", "Miss"), host
        plan = _edge_plan(rust_lookup_l1(d, host))
        assert plan == "classify", host
        # The trim changed only the bundle: the sidecar's own allow list still has the host, and allows it.
        assert host in redis.sets["allow"]
        assert await repository.is_whitelisted(f"http://{host}/", tenant_id="global") is True, host
        assert _apply_sidecar(plan, {"verdict": "allow"}) == "allowed_by_sidecar"
        if host not in left_timed:
            # An allow with no end time: later visits are answered from the filter's cache of that answer, as for
            # any host off the lists. A timed one never enters that cache (round 2, below).
            assert _edge_plan(rust_lookup_l1(d, host), l2="allow") == "l2_allow"
    # Kept allows are still allowed at the edge, and every block is still blocked there.
    kept = [h for h in ALLOWS[:EXACT_MAX] if h not in set(gone)][:50]
    assert kept and all(rust_lookup_l1(d, h) == ("Allow", "AllowExact") for h in kept)
    assert all(rust_lookup_l1(d, h) == ("Block", "BlockExact") for h in BLOCKS[:EXACT_MAX:20])


# ---------------------------------------------------------------------------------------------------------
# Visible on every trim: counter, gauge, inbox item, gateway row


@pytest.mark.asyncio
async def test_the_trim_is_counted_and_the_gauge_follows_the_published_bundle(trim_env, monkeypatch, caplog) -> None:
    redis, root = trim_env
    ref_out, ref_dir = await _build(monkeypatch, redis, root, "ref")
    limit = round(_served(_inner(ref_dir)) / 1.003)
    counter = sb.swg_edge_bundle_trimmed_total._value.get()
    with caplog.at_level("WARNING"):
        out, d = await _build(monkeypatch, redis, root, "live", limit)
    assert not out.get("skipped"), out
    n = _current(d)["bundle_trim"]["allows"]
    assert n > 0
    assert sb.swg_edge_bundle_trimmed_total._value.get() == counter + 1
    assert sb.swg_edge_bundle_trimmed_allows._value.get() == n
    assert "allow entries left out" in caplog.text and f"{n} allow" in caplog.text
    # Same input: content_unchanged. The gauge comes back from the live snapshot (a restarted worker), no count.
    sb.swg_edge_bundle_trimmed_allows.set(0)
    again = await sb.build_edge_policy_snapshot("global")
    assert again.get("reason") == "content_unchanged", again
    assert sb.swg_edge_bundle_trimmed_allows._value.get() == n
    assert sb.swg_edge_bundle_trimmed_total._value.get() == counter + 1
    # A bundle that fits again: the gauge goes back to 0, the counter stays.
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", UNLIMITED)
    redis.sets["allow"].add("a-new-allow.example-site.com")
    fits = await sb.build_edge_policy_snapshot("global")
    assert not fits.get("skipped"), fits
    assert _current(d)["bundle_trim"]["allows"] == 0
    assert sb.swg_edge_bundle_trimmed_allows._value.get() == 0
    assert sb.swg_edge_bundle_trimmed_total._value.get() == counter + 1


@pytest.mark.asyncio
async def test_the_inbox_item_is_open_while_the_published_bundle_is_trimmed(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    coll = EdgeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: coll)
    # No snapshot yet: not known, the row is left as it is (and the check is reported as not answered).
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(root / "nothing"))
    assert await inbox.sync_edge_bundle_trimmed() == "unknown"
    assert coll.docs == {}

    _time_allows(redis, ALLOWS)
    ref_out, ref_dir = await _build(monkeypatch, redis, root, "ref")
    limit = round(_served(_inner(ref_dir)) / 1.394)
    out, d = await _build(monkeypatch, redis, root, "live", limit)
    trim = _current(d)["bundle_trim"]
    assert await inbox.sync_edge_bundle_trimmed() == "trimmed"
    assert inbox.EDGE_BUNDLE_TRIMMED_KEY == "edge:bundle_trimmed" and set(coll.docs) == {"edge:bundle_trimmed"}
    row = coll.docs["edge:bundle_trimmed"]
    assert (row["state"], row["name"], row["severity"], row["count"]) == ("open", "edge.bundle_trimmed", "warning", 1)
    assert row["labels"] == {"count": str(trim["allows"]), "timed": str(trim["timed"]), "exact": str(trim["exact"])}
    assert str(trim["allows"]) in row["summary"] and "no block" in row["summary"].lower()

    # Edge policy off: nothing to leave out (no alert firing either): resolved.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)
    assert await inbox.sync_edge_bundle_trimmed() == "off"
    assert coll.docs["edge:bundle_trimmed"]["state"] == "resolved"
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    assert await inbox.sync_edge_bundle_trimmed() == "trimmed"
    assert (coll.docs["edge:bundle_trimmed"]["state"], coll.docs["edge:bundle_trimmed"]["count"]) == ("open", 2)

    # A bundle that fits again: resolved.
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", UNLIMITED)
    redis.sets["allow"].add("a-new-allow.example-site.com")
    assert not (await sb.build_edge_policy_snapshot("global")).get("skipped")
    assert await inbox.sync_edge_bundle_trimmed() == "not_trimmed"
    assert coll.docs["edge:bundle_trimmed"]["state"] == "resolved"


@pytest.mark.asyncio
async def test_the_inbox_check_runs_with_the_others_and_says_what_to_do(monkeypatch) -> None:
    title, todo = inbox.GUIDANCE["edge.bundle_trimmed"]
    assert title and todo and "block" in todo
    assert preferences.category_for("edge.bundle_trimmed", "warning") == "system"
    assert inbox.CHECK_LABELS["edge_bundle_trim"]
    for name in ("sync_licence", "sync_ai_guard", "sync_audit_trail", "sync_intranet_not_applied",
                 "sync_unknown_modules", "sync_appeal_base", "sync_password_list", "sync_siem_export_path"):
        monkeypatch.setattr(inbox, name, AsyncMock(return_value=None))
    monkeypatch.setattr(inbox, "sync_envoy_certs_incomplete", AsyncMock(return_value="complete"))
    for name in ("sync_dlp_flags", "sync_agents_not_checked_in", "sync_lookalike_blocks"):
        monkeypatch.setattr(producers, name, AsyncMock(return_value=0))
    check = AsyncMock(return_value="unknown")
    monkeypatch.setattr(inbox, "sync_edge_bundle_trimmed", check)
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    results = await inbox.sync_producers()
    check.assert_awaited_once()
    assert results["edge_bundle_trim"] is False  # not known is a check that did not answer
    check.return_value = "trimmed"
    assert (await inbox.sync_producers())["edge_bundle_trim"] is True


@pytest.mark.asyncio
async def test_the_gateway_row_shows_the_trim_of_the_version_it_applied(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    ref_out, ref_dir = await _build(monkeypatch, redis, root, "ref")
    limit = round(_served(_inner(ref_dir)) / 1.003)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(root / "live"))
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", limit)
    trimmed = await sb.build_edge_policy_snapshot("global")
    assert not trimmed.get("skipped"), trimmed
    n = _current(root / "live")["bundle_trim"]["allows"]
    assert n > 0
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", UNLIMITED)
    redis.sets["allow"].add("a-new-allow.example-site.com")
    whole = await sb.build_edge_policy_snapshot("global")
    assert not whole.get("skipped"), whole
    v1, v2 = int(trimmed["version"]), int(whole["version"])
    assert v2 > v1
    stats = {"envoy-a": f"amastan_policy_applied_version: {v1}\n", "envoy-b": f"amastan_policy_applied_version: {v2}\n"}

    async def fake_stats(base: str) -> str | None:
        return next((body for name, body in stats.items() if name in base), None)

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", fake_stats)
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: True)
    applied_mod._behind_since.clear()
    out = await applied_mod.collect_gateway_applied(envoy_a_base="http://envoy-a:9901",
                                                   envoy_b_base="http://envoy-b:9901")
    rows = {r["id"]: r for r in out["gateways"]}
    assert (rows["envoy_a"]["state"], rows["envoy_a"]["bundle_trimmed_allows"]) == ("behind", n)
    assert (rows["envoy_b"]["state"], rows["envoy_b"]["bundle_trimmed_allows"]) == ("applied", 0)
    # A version the builder has no record of, or stats that cannot be read: not known.
    stats = {"envoy-a": "amastan_policy_applied_version: 99999\n"}
    out = await applied_mod.collect_gateway_applied(envoy_a_base="http://envoy-a:9901",
                                                   envoy_b_base="http://envoy-b:9901")
    rows = {r["id"]: r for r in out["gateways"]}
    assert rows["envoy_a"]["bundle_trimmed_allows"] is None
    assert rows["envoy_b"]["bundle_trimmed_allows"] is None


# ---------------------------------------------------------------------------------------------------------
# The order, unit by unit


def test_trim_order_groups_a_timed_allow_with_every_host_the_filter_times_by_it() -> None:
    order = _bt().trim_order(
        exact_allow=["x.test", "www.x.test", "y.test", "z.test", "q.test", "www.q.test"],
        allow_bloom_domains=["x.test", "www.x.test", "y.test", "z.test", "bloom-only.test", "q.test", "www.q.test"],
        # The filter times www.x.test by x.test (no key of its own) and z.test by www.z.test (allow_expires_entry,
        # policy_snapshot.rs); q.test and www.q.test each have their own key.
        allow_expires={"x.test": 5, "www.z.test": 6, "bloom-only.test": 7, "q.test": 8, "www.q.test": 9},
    )
    by_host = {u.host: u for u in order}
    # Round 3: the exact allow without an end time first, then the timed ones.
    assert [u.kind for u in order] == ["exact"] + ["timed"] * 5
    assert set(by_host["x.test"].names) == {"x.test", "www.x.test"}
    assert by_host["www.z.test"].names == ("z.test",)
    assert by_host["bloom-only.test"].names == ("bloom-only.test",)
    assert by_host["q.test"].names == ("q.test",) and by_host["www.q.test"].names == ("www.q.test",)
    assert by_host["y.test"].kind == "exact" and by_host["y.test"].names == ("y.test",)
    timed = [u.host for u in order if u.kind == "timed"]
    assert timed == sorted(timed, key=_sha, reverse=True)


def test_the_estimated_size_of_every_cut_is_what_the_serialiser_writes() -> None:
    from sidecar.app.edge_policy.suffix_compiler import compile_bloom_bitmask

    bt = _bt()
    # Names the exact compiler folds (case, a trailing dot: one entry for two names) or leaves out (a 70-byte
    # label, no dot), a timed allow reached through its www. sibling, and allows only in the bloom.
    exact = [*_names("e", 40), "Mixed.Case.test", "dup.test", "dup.test.", "tdup.test", "tdup.test.",
             "x" * 70 + ".test", "nodot"]
    bloom = [*exact, *_names("f", 30)]
    expires = {h: 1_798_000_000_000 + i for i, h in enumerate([*_names("e", 10), *_names("f", 12), "www.tdup.test"])}
    kwargs = {
        "version": 7,
        "suffix_bytes": b"",
        "allow_exact_bytes": compile_exact_domains(exact)[0],
        "block_exact_bytes": compile_exact_domains(_names("b", 20))[0],
        "allow_bloom_bytes": compile_bloom_bitmask(bloom, size_bits=4096, num_hashes=3),
        "block_bloom_bytes": compile_bloom_bitmask(_names("b", 20), size_bits=4096, num_hashes=3),
        "bloom_bits": 4096,
        "bloom_hashes": 3,
        "allow_expires": expires,
        "scoped_fields": None,
    }
    untrimmed = _served(wasm_bundle.build_policy_bundle_inner(**kwargs))
    units = bt.trim_order(exact_allow=exact, allow_bloom_domains=bloom, allow_expires=expires)
    assert {u.host: set(u.names) for u in units}["www.tdup.test"] == {"tdup.test", "tdup.test."}
    sizes = bt.estimated_sizes(kwargs, untrimmed, units, exact, expires)
    assert len(sizes) == len(units) + 1 and sizes[0] == untrimmed
    for k in range(len(units) + 1):
        real = bt.measured_size(kwargs, units, k, exact_allow=exact, allow_bloom_domains=bloom, allow_expires=expires)
        assert sizes[k] == real, k
    assert sizes == sorted(sizes, reverse=True)


# ---------------------------------------------------------------------------------------------------------
# Round 2 (RULING W11 S05B ROUND 1): an allow that rests on a rule with an end time is never cached at the edge


def _l2_store(answer: dict, *, scoped: bool = False) -> str:
    """What the filter keeps in its verdict cache (L2) for a sidecar answer. ``cache_verdict_from_body``
    (my-wasm-filter/src/lib.rs:1679) calls ``l2_cache_verdict_for`` (policy_snapshot.rs:1529): never for a scoped
    host, else ``l2_cache_verdict`` (:1520): never for ``cacheable: false``, else the verdict
    (``classify_verdict_to_local``, :1507). Rust proof of both rules: T-W-04 (my-wasm-filter/src/scoped_tests.rs:357)."""
    if scoped or answer.get("cacheable") is False:
        return "Miss"
    return {"allow": "Allow", "block": "Block"}.get(str(answer.get("verdict", "")).strip().lower(), "Miss")


async def _passthrough(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


def _in_a_year() -> str:
    return (utc_now() + timedelta(days=365)).replace(microsecond=0).isoformat()


async def _sidecar_answer(
    monkeypatch,
    host: str,
    *,
    allows=(),
    wildcards=(),
    override: str | None = None,
    expiry: dict[str, str] | None = None,
    local: bool = False,
    method: str = "GET",
    expiry_read_fails: bool = False,
):
    """The sidecar's policy answer for ``host`` (``PolicyService.evaluate_preamble``, the policy step of both
    /classify and /classify/fast). ``expiry`` is ``swg:rule_expiry``; ``local`` answers the allow list from the
    worker's in-memory copy (``WHITELIST_LOCAL_ENABLED``, on by default) whose expiry overlay is cold."""
    from fastapi import BackgroundTasks

    from sidecar.app import auth as auth_mod
    from sidecar.app import whitelist_local
    from sidecar.app.classifier_utils import wildcard_parent_domains, www_alias_hosts
    from sidecar.app.models import ClassifyRequest
    from sidecar.app.policy.deps import set_classifier_facade
    from sidecar.app.policy.service import PolicyService
    from sidecar.tests.conftest import FakeRedis

    fake = FakeRedis()
    fake.hashes[EXPIRY_KEY] = dict(expiry or {})
    fake.sets[get_tenant_key("swg:active_wildcard_bases", tenant_id="global")] = set(wildcards)
    if expiry_read_fails:
        async def broken_hmget(*_a, **_k):
            raise ConnectionError("redis gone")

        fake.hmget = broken_hmget
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", local)
    set_classifier_facade(classifier)
    allow_set = set(allows)
    if local:
        monkeypatch.setattr(whitelist_local, "ensure_tenant_loaded", AsyncMock())
        monkeypatch.setattr(whitelist_local, "is_domain_whitelisted",
                            lambda _tid, d: any(h in allow_set for h in www_alias_hosts(d)))

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(
            domain_whitelisted=include_whitelist and not local and any(h in allow_set for h in www_alias_hosts(host)),
            wildcard_parent_hit=any(p in set(wildcards) for p in wildcard_parent_domains(host)),
            override=override,
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    url = f"http://{host}/"
    return await PolicyService.evaluate_preamble(
        url=url,
        safe_url=url,
        method=method,
        ja3_hash="",
        user_id="tester",
        peer_ip="127.0.0.1",
        identity=auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[]),
        classify_request=ClassifyRequest(url=url, method=method),
        background_tasks=BackgroundTasks(),
        _timing=None,
    )


@pytest.mark.asyncio
async def test_a_trimmed_timed_allow_is_answered_by_the_sidecar_on_every_request(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    ref, _out, d, _limit = await _scenario(monkeypatch, redis, root, 1.394, True)
    left_timed, _left_exact = _dropped(ref, _inner(d))
    host = sorted(left_timed)[0]
    assert rust_lookup_l1(d, host) == ("Miss", "Miss")
    expiry = dict(redis.hashes[EXPIRY_KEY])
    decision = await _sidecar_answer(monkeypatch, host, allows=redis.sets["allow"], expiry=expiry)
    assert (decision.hit_type, decision.response["verdict"]) == ("whitelist", "allow")
    assert decision.response["cacheable"] is False
    # So the filter never keeps it: the next request plans classify again, and the allow ends when the rule does.
    assert _l2_store(decision.response) == "Miss"
    assert _edge_plan(rust_lookup_l1(d, host), l2=None) == "classify"


@pytest.mark.asyncio
@pytest.mark.parametrize("local", [False, True], ids=["redis-list", "in-memory-list"])
async def test_an_untrimmed_timed_allow_answered_by_the_sidecar_is_not_cacheable(monkeypatch, local: bool) -> None:
    host = "timed.example-site.com"
    decision = await _sidecar_answer(monkeypatch, host, allows={host}, local=local,
                                     expiry={f"allow:{host}": _in_a_year()})
    assert decision.response["verdict"] == "allow" and decision.response["cacheable"] is False
    assert _l2_store(decision.response) == "Miss"
    # The www sibling shares the rule and its end time.
    decision = await _sidecar_answer(monkeypatch, f"www.{host}", allows={host}, local=local,
                                     expiry={f"allow:{host}": _in_a_year()})
    assert decision.response["verdict"] == "allow" and decision.response["cacheable"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("local", [False, True], ids=["redis-list", "in-memory-list"])
async def test_a_plain_exact_allow_keeps_todays_cacheability(monkeypatch, local: bool) -> None:
    host = "plain.example-site.com"
    # Another host's end time does not touch this one.
    decision = await _sidecar_answer(monkeypatch, host, allows={host, "timed.example-site.com"}, local=local,
                                     expiry={"allow:timed.example-site.com": _in_a_year()})
    assert (decision.hit_type, decision.response) == ("whitelist", {"verdict": "allow", "score": 0.0, "reason": "whitelist"})
    assert _l2_store(decision.response) == "Allow"


@pytest.mark.asyncio
async def test_timed_wildcard_override_and_suffix_allows_are_not_cacheable(monkeypatch) -> None:
    from sidecar.app.edge_policy import suffix_table

    host = "app.team-example.com"
    wild = await _sidecar_answer(monkeypatch, host, wildcards={"team-example.com"},
                                 expiry={"wildcard:*.team-example.com": _in_a_year()})
    assert (wild.hit_type, wild.response["cacheable"]) == ("whitelist", False)
    untimed_wild = await _sidecar_answer(monkeypatch, host, wildcards={"team-example.com"})
    assert untimed_wild.hit_type == "whitelist" and "cacheable" not in untimed_wild.response

    override = await _sidecar_answer(monkeypatch, host, override="allow",
                                     expiry={f"override:{host}": _in_a_year()})
    assert (override.hit_type, override.response["cacheable"]) == ("override_allow", False)
    untimed_override = await _sidecar_answer(monkeypatch, host, override="allow")
    assert untimed_override.hit_type == "override_allow" and "cacheable" not in untimed_override.response

    # A tenant suffix allow comes from an active wildcard base; its end time is the wildcard's (W11 s07a round 2: the
    # branch reads the matched base, and checks that base's end time from the same read).
    monkeypatch.setattr(suffix_table, "lookup_allow_match", lambda h: suffix_table.SuffixMatch(
        verdict=0, cdn_class=1, suffix_len=len("team-example.com"), suffix="team-example.com")
        if h.endswith(".team-example.com") else None)
    suffix = await _sidecar_answer(monkeypatch, host, expiry={"wildcard:team-example.com": _in_a_year()})
    assert (suffix.hit_type, suffix.response["cacheable"]) == ("suffix_allow", False)
    untimed_suffix = await _sidecar_answer(monkeypatch, host)
    assert untimed_suffix.hit_type == "suffix_allow" and "cacheable" not in untimed_suffix.response


@pytest.mark.asyncio
@pytest.mark.parametrize("local", [False, True], ids=["redis-list", "in-memory-list"])
async def test_an_end_time_that_cannot_be_read_makes_the_allow_per_request(monkeypatch, local: bool) -> None:
    from sidecar.app.policy import service as service_mod
    from sidecar.circuit_breaker import CIRCUIT_OPEN

    host = "plain.example-site.com"
    # The allow itself still stands (no end time was found where the list check reads it); whether it rests on
    # one cannot be told, so the answer is for this request only.
    decision = await _sidecar_answer(monkeypatch, host, allows={host}, local=local, expiry_read_fails=True)
    assert (decision.hit_type, decision.response["verdict"]) == ("whitelist", "allow")
    assert decision.response["cacheable"] is False
    # An open Redis breaker is the same: not known, so not cacheable.
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=CIRCUIT_OPEN))
    answer = await service_mod._with_timed_rule_flag(
        {"verdict": "allow", "reason": "override"}, domain=host, tenant_id="global", kinds=("override",)
    )
    assert answer == {"verdict": "allow", "reason": "override", "cacheable": False}


@pytest.mark.asyncio
async def test_the_scoped_rule_is_unchanged(monkeypatch) -> None:
    """A scoped host's answer never enters L2, cacheable or not (T-W-04); round 2 adds nothing for it."""
    host = sorted(_SCOPED_EXACT)[0]
    decision = await _sidecar_answer(monkeypatch, host, allows={host})
    assert decision.response == {"verdict": "allow", "score": 0.0, "reason": "whitelist"}
    assert _l2_store(decision.response, scoped=True) == "Miss"
    assert _l2_store({**decision.response, "cacheable": True}, scoped=True) == "Miss"
    assert _l2_store(decision.response, scoped=False) == "Allow"


# ---------------------------------------------------------------------------------------------------------
# Round 2 (6): the fail mode published with each version, on the gateway row


@pytest.mark.asyncio
async def test_the_gateway_row_shows_the_fail_mode_published_with_the_version_it_applied(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    live = root / "live"
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(live))
    # The shipped default (config.py WASM_FAIL_OPEN "false"; no layout sets it).
    monkeypatch.setattr(config_mod, "WASM_FAIL_OPEN", False)
    closed = await sb.build_edge_policy_snapshot("global")
    assert not closed.get("skipped"), closed
    assert _current(live)["fail_open"] is False and _outer(live)["fail_open"] is False
    monkeypatch.setattr(config_mod, "WASM_FAIL_OPEN", True)
    redis.sets["allow"].add("one-more-allow.example-site.com")
    opened = await sb.build_edge_policy_snapshot("global")
    assert not opened.get("skipped"), opened
    assert _current(live)["fail_open"] is True and _outer(live)["fail_open"] is True
    v1, v2 = int(closed["version"]), int(opened["version"])
    # A version published before the record existed: its manifest has no fail_open.
    old = json.loads((live / f"global-v{v1}.json").read_text(encoding="utf-8"))
    old.pop("fail_open")
    (live / "global-v990.json").write_text(json.dumps(old), encoding="utf-8")
    stats = {"envoy-a": f"amastan_policy_applied_version: {v1}\n", "envoy-b": f"amastan_policy_applied_version: {v2}\n"}

    async def fake_stats(base: str) -> str | None:
        return next((body for name, body in stats.items() if name in base), None)

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", fake_stats)
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: True)
    applied_mod._behind_since.clear()

    async def rows() -> dict:
        out = await applied_mod.collect_gateway_applied(envoy_a_base="http://envoy-a:9901",
                                                       envoy_b_base="http://envoy-b:9901")
        return {r["id"]: r for r in out["gateways"]}

    got = await rows()
    assert got["envoy_a"]["fail_open"] is False
    assert got["envoy_b"]["fail_open"] is True
    # Unknown is null, never a default: no manifest for the version, a manifest without the field, no stats.
    stats = {"envoy-a": "amastan_policy_applied_version: 99999\n", "envoy-b": "amastan_policy_applied_version: 990\n"}
    got = await rows()
    assert got["envoy_a"]["fail_open"] is None
    assert got["envoy_b"]["fail_open"] is None
    stats = {}
    got = await rows()
    assert got["envoy_a"]["fail_open"] is None and got["envoy_b"]["fail_open"] is None


# ---------------------------------------------------------------------------------------------------------
# Round 2 (5): the alert rule


ALERT = "EdgePolicyBundleTrimmed"
REPO = Path(__file__).resolve().parents[2]
PROM = REPO / "monitoring/prometheus"
# Words an operator should not have to know (internals, metric and component names).
JARGON = ("sidecar", "wasm", "redis", "bloom", "snapshot", "manifest", "swg_", "l1", "l2", "envoy", "trim", "pid")


def _rule_in(path: Path) -> dict:
    import yaml

    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    found = [r for g in doc.get("groups") or [] for r in g.get("rules") or [] if r.get("alert") == ALERT]
    assert len(found) == 1, f"{path.relative_to(REPO)}: {len(found)} {ALERT} rules"
    return found[0]


def test_the_alert_fires_after_ten_minutes_of_a_trimmed_bundle_in_plain_words() -> None:
    rule = _rule_in(PROM / "alert-rules.yml")
    assert " ".join(str(rule["expr"]).split()) == "max without (pid) (swg_edge_bundle_trimmed_allows) > 0"
    assert rule["for"] == "10m"
    assert rule["labels"] == {"severity": "warning"}
    summary = rule["annotations"]["summary"]
    assert "{{ $value" in summary
    assert "allow" in summary.lower() and "left out" in summary.lower() and "appliance" in summary.lower()
    plain = summary.lower().replace("{{ $value | printf \"%.0f\" }}", "")
    assert not [w for w in JARGON if w in plain], summary
    assert "no block" in rule["annotations"]["description"].lower()


def test_the_alert_is_in_every_shipped_rule_file() -> None:
    import re

    source = _rule_in(PROM / "alert-rules.yml")
    # The pack a customer loads into their own Prometheus (generated from alert-rules*.yml).
    pack = _rule_in(REPO / "monitoring/integrations/prometheus-rules/amastan-rules.yml")
    assert {k: pack[k] for k in ("expr", "for", "labels", "annotations")} == {
        k: source[k] for k in ("expr", "for", "labels", "annotations")
    }
    # Every Prometheus configuration loads alert-rules.yml, and every shipped Prometheus service mounts it.
    for cfg in ("prometheus.yml", "prometheus-ha.yml", "prometheus-standard.yml"):
        assert "/etc/prometheus/alert-rules.yml" in (PROM / cfg).read_text(encoding="utf-8"), cfg
    assert "/etc/prometheus/alert-rules.yml" in (REPO / "deploy/k8s/config/prometheus-k8s.yaml").read_text(encoding="utf-8")
    assert "alert-rules.yml=../../monitoring/prometheus/alert-rules.yml" in (
        REPO / "deploy/k8s/kustomization.yaml").read_text(encoding="utf-8")
    mount = "./monitoring/prometheus/alert-rules.yml:/etc/prometheus/alert-rules.yml"
    for compose, services in (("docker-compose.yml", ("prometheus", "prometheus_ha")),
                              ("compose/layout/standard.yml", ("prometheus_ha",))):
        text = (REPO / compose).read_text(encoding="utf-8")
        for svc in services:
            m = re.search(rf"(?m)^  {svc}:\n((?:    .*\n|[ \t]*\n)*)", text)
            assert m and mount in m.group(1), f"{compose}: {svc}"
    # The Zabbix templates carry one trigger per alert rule (test_w9_3_zabbix_parity): this one included.
    for version in ("6.0", "7.0"):
        assert ALERT in (REPO / f"monitoring/integrations/zabbix/amastan-template-{version}.yaml").read_text(encoding="utf-8")


def test_the_alert_has_a_promtool_case_and_folds_into_the_edge_row() -> None:
    case = REPO / "tests/prometheus/alert-rules-w11-s05b.test.yml"
    text = case.read_text(encoding="utf-8")
    assert "rule_files: [alert-rules.yml]" in text and f"alertname: {ALERT}" in text
    assert "swg_edge_bundle_trimmed_allows" in text
    # Round 3: no row carries the alert's name (it folds into edge:bundle_trimmed), so it has no guidance or
    # category of its own; the row's are the system item's.
    assert ALERT not in inbox.GUIDANCE and ALERT not in preferences._NAME_CATEGORY
    title, todo = inbox.GUIDANCE["edge.bundle_trimmed"]
    assert "appliance" in title.lower() and "block" in todo.lower()
    assert preferences.category_for("edge.bundle_trimmed", "warning") == "system"


# ---------------------------------------------------------------------------------------------------------
# Round 3 (CTO ruling W11 S05B round 2, Q1 (b)): one inbox row for one condition. The alert on the gauge folds into
# edge:bundle_trimmed: one row, one notification; the row clears only when the gauge is 0 and the alert resolved,
# and a source that cannot tell (an unknown gauge, an Alertmanager that does not answer) changes nothing.

TRIM_KEY = "edge:bundle_trimmed"
EDGE_SUMMARY = "716 allow entries are left out of the edge bundle; the appliance checks those sites"


def _am_alert(fingerprint: str = "fp-edge-a", *, name: str = ALERT, inhibited: bool = False, **labels) -> dict:
    return {
        "fingerprint": fingerprint,
        "labels": {"alertname": name, "severity": "warning", "instance": "sidecar-a:8010", "job": "sidecar", **labels},
        "annotations": {"summary": EDGE_SUMMARY if name == ALERT else "disk 88%"},
        # Alertmanager's startsAt becomes the row's first_seen and opened_at: a recent start, so it notifies.
        "startsAt": (utc_now() - timedelta(seconds=30)).isoformat().replace("+00:00", "Z"),
        "status": {"state": "suppressed" if inhibited else "active", "inhibitedBy": ["x"] if inhibited else []},
    }


class _Loop:
    """The background loop's two sources (``sync_if_due``: Alertmanager first, then the checks), with Alertmanager,
    the live snapshot and Mongo faked, and every notification the rows would send (chat and an immediate mail)."""

    def __init__(self, monkeypatch, rng: random.Random | None = None) -> None:
        import httpx

        from sidecar.app.notifications import dispatch

        self.coll = EdgeColl(rng)
        monkeypatch.setattr(inbox, "_coll", lambda: self.coll)
        monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
        self.snapshot: dict = {"ready": False}
        monkeypatch.setattr(sb, "read_snapshot_status", lambda tenant_id="global": self.snapshot)
        self.alerts: list[dict] | None = []  # None: Alertmanager does not answer

        def handler(request: httpx.Request) -> httpx.Response:
            if self.alerts is None:
                return httpx.Response(503)
            return httpx.Response(200, json=self.alerts)

        self._httpx, self._handler, self._dispatch = httpx, handler, dispatch
        self.start = utc_now() - timedelta(minutes=1)
        self.chat_state: dict = {"created_at": self.start}
        self.mail_state: dict = {"created_at": self.start}
        self.opened = self.cleared = self.mails = 0
        self.marks: list[tuple] = []  # round 4: the occurrence of every immediate mail, ("imm", id, count)
        self.chat_marks: list[tuple] = []  # and of every chat "open" post

    def gauge(self, n: int | None) -> None:
        """The live snapshot's trim (None: no readable snapshot)."""
        self.snapshot = {"ready": False} if n is None else {
            "ready": True, "bundle_trim": {"allows": n, "timed": n // 4, "exact": n - n // 4}}

    async def alertmanager(self):
        async with self._httpx.AsyncClient(transport=self._httpx.MockTransport(self._handler)) as client:
            return await inbox.sync_alertmanager(client, "http://am")

    async def tick(self):
        found = await self.alertmanager()
        gauge = await inbox.sync_edge_bundle_trimmed()
        self.notify()
        return found, gauge

    def notify(self, now=None) -> None:
        from zoneinfo import ZoneInfo

        d = self._dispatch
        items = [inbox._render_row(r, user_id="") for r in self.coll.docs.values()]
        now = now or utc_now()
        posts, self.chat_state = d.chat_plan(self.chat_state, items, now)
        for post in posts:
            d.apply_mark(self.chat_state, post["mark"], now)
            self.opened += post["state"] == "open"
            self.cleared += post["state"] == "cleared"
            if post["state"] == "open":
                self.chat_marks.append(post["mark"])
        mails, self.mail_state = d.plan("ops", preferences.default_prefs("ops@example.test"), self.mail_state, items,
                                        now, ZoneInfo("UTC"))
        for mail in mails:
            d.apply_mark(self.mail_state, mail["mark"], now)
            self.mails += mail["kind"] == "notification"
            if mail["kind"] == "notification":
                self.marks.append(mail["mark"])

    def row(self) -> dict:
        assert set(self.coll.docs) == {TRIM_KEY}, sorted(self.coll.docs)  # one row, never one of the alert's own
        return self.coll.docs[TRIM_KEY]

    def state(self) -> str:
        return self.row()["state"]


@pytest.mark.asyncio
async def test_the_gauge_first_then_the_alert_is_one_row_and_one_notification(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    loop.gauge(716)
    assert await loop.tick() == (0, "trimmed")
    assert (loop.state(), loop.row()["count"], loop.opened, loop.mails) == ("open", 1, 1, 1)
    # Ten minutes later the alert fires: the same row, no second notification.
    loop.alerts = [_am_alert()]
    for _ in range(3):
        assert await loop.tick() == (1, "trimmed")
    row = loop.row()
    assert (row["state"], row["count"], row["name"], row["source"]) == ("open", 1, "edge.bundle_trimmed", "edge_policy")
    assert (loop.opened, loop.mails) == (1, 1)
    # The alert state is on the row document, not in labels, and not in the API answer.
    assert row["labels"] == {"count": "716", "timed": "179", "exact": "537"}
    assert row[inbox.EDGE_TRIM_ALERT_PART] is True and row[inbox.EDGE_TRIM_GAUGE_PART] is True
    item = inbox._render_row(row, user_id="")
    assert not set(item) & {inbox.EDGE_TRIM_ALERT_PART, inbox.EDGE_TRIM_GAUGE_PART}
    assert item["labels"] == {"count": "716", "timed": "179", "exact": "537"}


@pytest.mark.asyncio
async def test_the_alert_first_then_the_gauge_is_one_row_and_one_notification(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    loop.alerts = [_am_alert()]
    # No readable snapshot yet: the alert opens the row on its own.
    assert await loop.tick() == (1, "unknown")
    row = loop.row()
    assert (row["state"], row["count"], row["name"], row["source"]) == ("open", 1, "edge.bundle_trimmed", "edge_policy")
    assert row["summary"] == EDGE_SUMMARY and row["category"] == "system"
    assert (loop.opened, loop.mails) == (1, 1)
    loop.gauge(716)
    for _ in range(3):
        assert await loop.tick() == (1, "trimmed")
    row = loop.row()
    assert (row["state"], row["count"]) == ("open", 1)
    assert row["labels"] == {"count": "716", "timed": "179", "exact": "537"}
    assert (loop.opened, loop.mails) == (1, 1)


@pytest.mark.asyncio
async def test_the_gauge_at_zero_keeps_the_row_open_until_the_alert_resolves(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    loop.gauge(716)
    loop.alerts = [_am_alert()]
    await loop.tick()
    loop.gauge(0)
    for _ in range(2):
        assert await loop.tick() == (1, "not_trimmed")
        assert loop.state() == "open"
    loop.alerts = []
    assert await loop.tick() == (0, "not_trimmed")
    assert loop.state() == "resolved"
    assert (loop.row()["count"], loop.opened, loop.cleared, loop.mails) == (1, 1, 1, 1)


@pytest.mark.asyncio
async def test_the_alert_resolving_keeps_the_row_open_until_the_gauge_is_zero(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    loop.gauge(716)
    loop.alerts = [_am_alert()]
    await loop.tick()
    loop.alerts = []
    for _ in range(2):
        assert await loop.tick() == (0, "trimmed")
        assert loop.state() == "open"
    loop.gauge(0)
    assert await loop.tick() == (0, "not_trimmed")
    assert loop.state() == "resolved"
    assert (loop.row()["count"], loop.opened, loop.cleared, loop.mails) == (1, 1, 1, 1)


@pytest.mark.asyncio
async def test_alertmanager_not_answering_never_clears_the_alert_part(monkeypatch) -> None:
    import httpx

    loop = _Loop(monkeypatch)
    loop.gauge(716)
    loop.alerts = [_am_alert()]
    await loop.tick()
    loop.gauge(0)
    loop.alerts = None  # 503
    for _ in range(2):
        assert await loop.tick() == (None, "not_trimmed")
        assert loop.state() == "open"

    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    loop._handler = refused
    assert await loop.tick() == (None, "not_trimmed")
    assert loop.state() == "open" and loop.row()[inbox.EDGE_TRIM_ALERT_PART] is True
    assert (loop.opened, loop.cleared) == (1, 0)


@pytest.mark.asyncio
async def test_an_unknown_gauge_leaves_the_row_as_it_is(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    loop.gauge(716)
    loop.alerts = [_am_alert()]
    await loop.tick()
    before = {k: v for k, v in loop.row().items() if k not in ("last_seen", inbox.EDGE_TRIM_ALERT_PART)}
    # No readable snapshot, and the alert resolved: the gauge part is not known, so the row stays as it is.
    loop.gauge(None)
    loop.alerts = []
    for _ in range(2):
        assert await loop.tick() == (0, "unknown")
    after = {k: v for k, v in loop.row().items() if k not in ("last_seen", inbox.EDGE_TRIM_ALERT_PART)}
    assert after == before and after["state"] == "open"
    assert (loop.opened, loop.cleared) == (1, 0)


@pytest.mark.asyncio
async def test_the_alert_never_opens_a_row_of_its_own(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    # Two sidecars, two series, two alerts (one held by an inhibit rule): still the one row.
    loop.alerts = [_am_alert("fp-a"), _am_alert("fp-b", instance="sidecar-b:8010", inhibited=True)]
    assert await loop.tick() == (1, "unknown")
    assert loop.state() == "open"
    assert not [r for r in loop.coll.docs.values() if r.get("name") == ALERT or str(r["_id"]).startswith("am:")]
    # Only the held copy is listed: the alert part is neither set nor cleared.
    loop.alerts = [_am_alert("fp-b", instance="sidecar-b:8010", inhibited=True)]
    assert await loop.tick() == (1, "unknown")
    assert loop.state() == "open" and loop.row()[inbox.EDGE_TRIM_ALERT_PART] is True
    # Held copy only, from the start: no row at all.
    other = _Loop(monkeypatch)
    other.alerts = [_am_alert("fp-b", inhibited=True)]
    assert await other.tick() == (1, "unknown")
    assert other.coll.docs == {}
    # Nothing reads a row named after the alert any more.
    assert ALERT not in inbox.GUIDANCE and ALERT not in preferences._NAME_CATEGORY
    assert inbox.EDGE_BUNDLE_TRIMMED_ALERT == ALERT


@pytest.mark.asyncio
async def test_other_alertmanager_alerts_behave_exactly_as_before(monkeypatch) -> None:
    loop = _Loop(monkeypatch)
    disk = _am_alert("f1", name="HostDiskSpaceLow")
    held = _am_alert("f2", name="HostDiskSpaceCritical", inhibited=True)
    loop.alerts = [disk, held, _am_alert()]
    assert await loop.alertmanager() == 3
    row = loop.coll.docs["am:f1"]
    assert (row["state"], row["name"], row["source"], row["summary"]) == ("open", "HostDiskSpaceLow", "alertmanager",
                                                                         "disk 88%")
    assert row["labels"] == disk["labels"] and not set(row) & inbox._INTERNAL_ROW_FIELDS
    assert "am:f2" not in loop.coll.docs  # held by an inhibit rule: no row (LABA-13)
    loop.alerts = None
    assert await loop.alertmanager() is None
    assert loop.coll.docs["am:f1"]["state"] == "open"  # an Alertmanager outage resolves nothing
    loop.alerts = [_am_alert()]
    assert await loop.alertmanager() == 1
    assert loop.coll.docs["am:f1"]["state"] == "resolved"
    assert loop.coll.docs[TRIM_KEY]["state"] == "open"


# ---------------------------------------------------------------------------------------------------------
# Round 4 (RULING (CTO) W11 S05B ROUND 4): two writers open edge:bundle_trimmed, the gauge sync (the background
# leader) and _edge_trim_alert_firing (every worker). Whatever the interleaving: one row, one count per reopen, and
# one notification per occurrence. EdgeColl yields to the event loop inside every call, so the writers interleave
# between calls (a call itself is one atomic Mongo single-document operation); each race runs RACE_RUNS times with
# a different seed (the yields) and writer order, and every run is asserted.

RACE_RUNS = 60
ALERT_STARTS = timedelta(seconds=30)


def _write_kind(flt: dict, update: dict) -> str:
    put = update.get("$set", {})
    if flt.get("state") == inbox.RESOLVED:
        return "reopen"
    if put.get("state") == inbox.RESOLVED:
        return "resolve"
    if put and set(put) <= inbox._INTERNAL_ROW_FIELDS | {"last_seen"}:
        return "part"
    if flt.get("state") == {"$ne": inbox.RESOLVED}:
        return "refresh"
    return "other"


class EdgeColl(FakeColl):
    """The inbox FakeColl as Mongo 8 answers the edge writers (round 4).

    - ``find_one`` / ``insert_one`` / ``update_one`` yield to the event loop before and after they read or write
      (``rng``: 0 to 3 times each; no ``rng``: once).
    - ``insert_one`` of an ``_id`` that is there raises ``DuplicateKeyError``.
    - ``update_one(..., upsert=True)`` on an ``_id`` that is there is an update, ``$setOnInsert`` not applied (Mongo 8
      retries a concurrent ``_id``-equality upsert as one); a filter that misses a row whose ``_id`` is there tries
      the insert, so ``DuplicateKeyError``.
    - ``update_one`` reports ``matched_count``. ``before(op, flt, update)`` runs just before a write is applied.
    """

    def __init__(self, rng: random.Random | None = None) -> None:
        super().__init__()
        self.rng = rng
        self.before = None
        self.writes: list[str] = []

    async def _yield(self) -> None:
        for _ in range(self.rng.randint(0, 3) if self.rng else 1):
            await asyncio.sleep(0)

    async def find_one(self, flt, projection=None):
        await self._yield()
        row = await super().find_one(flt, projection)
        await self._yield()
        return row

    async def insert_one(self, doc):
        from pymongo.errors import DuplicateKeyError

        await self._yield()
        if self.before:
            self.before("insert", {"_id": doc["_id"]}, None)
        self.writes.append("insert")
        if doc["_id"] in self.docs:
            raise DuplicateKeyError(f"E11000 duplicate key error index: _id_ dup key: {doc['_id']}")
        self.docs[doc["_id"]] = copy.deepcopy(doc)
        await self._yield()
        return SimpleNamespace(inserted_id=doc["_id"], acknowledged=True)

    async def update_one(self, flt, update, upsert=False):
        from pymongo.errors import DuplicateKeyError

        await self._yield()
        if self.before:
            self.before("update", flt, update)
        self.writes.append(_write_kind(flt, update))
        matched = any(_match(d, flt) for d in self.docs.values())
        if not matched and upsert and flt.get("_id") in self.docs:
            raise DuplicateKeyError(f"E11000 duplicate key error index: _id_ dup key: {flt['_id']}")
        await super().update_one(flt, update, upsert=upsert)
        await self._yield()
        return SimpleNamespace(matched_count=int(matched), modified_count=int(matched or upsert),
                               upserted_id=None if matched or not upsert else flt["_id"])


def _race_loop(monkeypatch, seed: int) -> _Loop:
    loop = _Loop(monkeypatch, rng=random.Random(seed))
    # The person and the chat channel subscribed two hours ago, so every open of this test notifies.
    start = utc_now() - timedelta(hours=2)
    loop.chat_state, loop.mail_state = {"created_at": start}, {"created_at": start}
    return loop


async def _open_and_notified_an_hour_ago(loop: _Loop) -> None:
    """The row as the gauge sync opened it, its mail and chat post sent an hour ago (past the reopen cool-down)."""
    loop.gauge(716)
    assert await inbox.sync_edge_bundle_trimmed() == "trimmed"
    loop.notify(utc_now() - timedelta(hours=1))
    assert loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 1)]
    loop.marks.clear()
    loop.chat_marks.clear()
    loop.coll.writes.clear()


def _gauge_writer(loop: _Loop, n: int = 716):
    async def write() -> None:
        loop.gauge(n)
        assert await inbox.sync_edge_bundle_trimmed() == ("trimmed" if n else "not_trimmed")
    return write


async def _alert_writer() -> None:
    await inbox._edge_trim_alert_firing(severity="warning", summary=EDGE_SUMMARY, first_seen=utc_now() - ALERT_STARTS)


async def _alert_clearer() -> None:
    await inbox._edge_trim_alert_cleared()


async def _race(loop: _Loop, seed: int, *writers) -> None:
    """Run the writers at once, in a seed-dependent order, with the dispatch planner running between their calls
    (a count that moves twice is seen moving twice); then plan again past the 15-minute reopen cool-down, so every
    occurrence that is still open is planned."""
    orders = list(itertools.permutations(writers))
    order = orders[seed % len(orders)]
    done = asyncio.Event()

    async def at_once() -> None:
        try:
            await asyncio.gather(*(w() for w in order))
        finally:
            done.set()

    async def dispatcher() -> None:
        while not done.is_set():
            loop.notify()
            await asyncio.sleep(0)

    await asyncio.wait_for(asyncio.gather(at_once(), dispatcher()), timeout=10)
    now = utc_now()
    for minutes in (0, 16, 32):
        loop.notify(now + timedelta(minutes=minutes))


GAUGE_LABELS = {"count": "716", "timed": "179", "exact": "537"}


class _Runs:
    """Every run's checks: a failed check is kept with its seed, and the test fails at the end if any run failed, with
    every failed run listed (all runs are asserted, and the report shows how many and how)."""

    def __init__(self) -> None:
        self.failed: list[str] = []
        self.counts: dict[int, int] = {}

    def check(self, seed: int, ok: bool, what: str) -> None:
        if not ok:
            self.failed.append(f"seed {seed}: {what}")

    def saw(self, row: dict) -> None:
        self.counts[row["count"]] = self.counts.get(row["count"], 0) + 1

    def done(self) -> None:
        counts = dict(sorted(self.counts.items()))
        assert not self.failed, (
            f"{len(self.failed)} failed checks over {RACE_RUNS} runs; runs per final count {counts}; "
            + "; ".join(self.failed[:12])
        )


@pytest.mark.asyncio
async def test_race_a_a_reopen_by_both_writers_at_once_counts_once(monkeypatch) -> None:
    runs = _Runs()
    for seed in range(RACE_RUNS):
        loop = _race_loop(monkeypatch, seed)
        await _open_and_notified_an_hour_ago(loop)
        loop.gauge(0)
        assert await inbox.sync_edge_bundle_trimmed() == "not_trimmed"
        assert (loop.state(), loop.row()["count"]) == ("resolved", 1)
        await _race(loop, seed, _gauge_writer(loop), _alert_writer)
        row = loop.row()  # exactly one row
        runs.saw(row)
        runs.check(seed, (row["state"], row["count"]) == ("open", 2), f"state, count {row['state']}, {row['count']}")
        runs.check(seed, loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 2)],
                   f"mails {loop.marks}, chat {loop.chat_marks}")
        runs.check(seed, row["labels"] == GAUGE_LABELS, f"labels {row['labels']}")  # the alert path writes none
        runs.check(seed, row.get(inbox.EDGE_TRIM_GAUGE_PART) is True and row.get(inbox.EDGE_TRIM_ALERT_PART) is True,
                   "parts")
        runs.check(seed, "resolved_at" not in row, "resolved_at kept")
    runs.done()


@pytest.mark.asyncio
async def test_race_b_a_fresh_open_by_both_writers_at_once_is_one_row_counted_once(monkeypatch) -> None:
    runs = _Runs()
    for seed in range(RACE_RUNS):
        loop = _race_loop(monkeypatch, seed)
        loop.gauge(716)
        await _race(loop, seed, _gauge_writer(loop), _alert_writer)
        row = loop.row()
        runs.saw(row)
        runs.check(seed, (row["state"], row["count"]) == ("open", 1), f"state, count {row['state']}, {row['count']}")
        runs.check(seed, loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 1)],
                   f"mails {loop.marks}, chat {loop.chat_marks}")
        # Round 4b: whichever writer inserts, the alert's insert or refresh never leaves {} over the gauge's labels.
        runs.check(seed, row["labels"] == GAUGE_LABELS, f"labels {row['labels']}")
        # Both writers returned seeing allows left out: both parts say so (the alert's too, when the gauge sync
        # inserted the row between the alert's first part write and its read).
        runs.check(seed, row.get(inbox.EDGE_TRIM_GAUGE_PART) is True, "gauge part")
        alert = row.get(inbox.EDGE_TRIM_ALERT_PART)
        runs.check(seed, alert is True, f"alert part {alert}")
    runs.done()


@pytest.mark.asyncio
async def test_race_c_an_acknowledged_row_stays_acknowledged_with_its_count(monkeypatch) -> None:
    runs = _Runs()
    for seed in range(RACE_RUNS):
        loop = _race_loop(monkeypatch, seed)
        await _open_and_notified_an_hour_ago(loop)
        assert await inbox.acknowledge(TRIM_KEY, user_id="ana")
        await _race(loop, seed, _gauge_writer(loop), _alert_writer)
        row = loop.row()
        runs.saw(row)
        runs.check(seed, (row["state"], row["count"], row.get("acked_by")) == ("acknowledged", 1, "ana"),
                   f"state, count {row['state']}, {row['count']}")
        # An acknowledged row is not reopened: no new occurrence is due.
        runs.check(seed, loop.marks == loop.chat_marks == [], f"mails {loop.marks}, chat {loop.chat_marks}")
    runs.done()


@pytest.mark.asyncio
async def test_race_d_a_reopen_against_a_resolve_ends_where_the_parts_say(monkeypatch) -> None:
    runs = _Runs()
    for seed in range(RACE_RUNS):
        loop = _race_loop(monkeypatch, seed)
        await _open_and_notified_an_hour_ago(loop)
        await _alert_writer()
        loop.coll.writes.clear()
        # The bundle fits again (gauge sync), one worker sees the alert gone, another sees it firing again.
        await _race(loop, seed, _gauge_writer(loop, 0), _alert_clearer, _alert_writer)
        row = loop.row()
        runs.saw(row)
        state, gauge, alert = row["state"], row.get(inbox.EDGE_TRIM_GAUGE_PART), row.get(inbox.EDGE_TRIM_ALERT_PART)
        runs.check(seed, gauge is False, f"gauge part {gauge}")  # the gauge sync's last word
        # Resolved only with both parts clear; open only while a part says allows are left out.
        runs.check(seed, (state == inbox.RESOLVED and alert is not True) or (state == inbox.OPEN and alert is True),
                   f"state {state} with the alert part {alert}")
        runs.check(seed, row["count"] in (1, 2), f"count {row['count']}")  # up by at most 1
        runs.check(seed, len(loop.marks) <= row["count"] - 1 and set(loop.marks) <= {("imm", TRIM_KEY, 2)},
                   f"mails {loop.marks}")
        if state == inbox.OPEN and row["count"] == 2:
            runs.check(seed, loop.marks == [("imm", TRIM_KEY, 2)], f"mails {loop.marks}")
    runs.done()


def _resolve_before_refresh(loop: _Loop, *, reopened_before_reopen: bool = False):
    """The fake's hook for race E: just before a refresh write, the row is resolved (the same writes as
    ``inbox.resolve``); with ``reopened_before_reopen`` every reopen write also finds the row open (another writer
    reopened it), so neither step matches on any pass."""
    seen = {"refresh": 0}

    def before(op: str, flt: dict, update: dict | None) -> None:
        kind = "insert" if op == "insert" else _write_kind(flt, update)
        row = loop.coll.docs.get(TRIM_KEY)
        if row is None:
            return
        if kind == "reopen" and reopened_before_reopen:
            row["state"] = inbox.OPEN
        if kind == "refresh" and (reopened_before_reopen or seen["refresh"] == 0):
            seen["refresh"] += 1
            row.update(state=inbox.RESOLVED, resolved_at=utc_now())
            for k in ("close_reason", "closed_by", "closed_at"):
                row.pop(k, None)

    return before


@pytest.mark.asyncio
async def test_race_e_a_row_resolved_between_the_reopen_and_the_refresh_is_reopened_once(monkeypatch) -> None:
    runs = _Runs()
    for seed in range(RACE_RUNS):
        loop = _race_loop(monkeypatch, seed)
        await _open_and_notified_an_hour_ago(loop)
        loop.coll.before = _resolve_before_refresh(loop)
        await _race(loop, seed, _gauge_writer(loop), _alert_writer)
        row, writes = loop.row(), loop.coll.writes
        runs.saw(row)
        runs.check(seed, (row["state"], row["count"]) == ("open", 2), f"state, count {row['state']}, {row['count']}")
        runs.check(seed, loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 2)],
                   f"mails {loop.marks}, chat {loop.chat_marks}")
        runs.check(seed, row["labels"] == GAUGE_LABELS and "resolved_at" not in row, f"labels {row['labels']}")
        # The gauge sync's first pass met the row open (no reopen), then resolved (no refresh): its second pass ran.
        runs.check(seed, writes.count("insert") >= 2 and writes.count("refresh") >= 1, f"writes {writes}")
    runs.done()


@pytest.mark.asyncio
async def test_race_e_a_second_pass_that_misses_too_warns_once_and_returns(monkeypatch, caplog) -> None:
    caplog.set_level(logging.WARNING, logger=inbox.logger.name)
    runs = _Runs()
    for seed in range(RACE_RUNS):
        caplog.clear()
        loop = _race_loop(monkeypatch, seed)
        await _open_and_notified_an_hour_ago(loop)
        loop.coll.before = _resolve_before_refresh(loop, reopened_before_reopen=True)
        await asyncio.wait_for(_race(loop, seed, _gauge_writer(loop)), timeout=5)  # it returns
        runs.saw(loop.row())  # one row
        writes = [w for w in loop.coll.writes if w in ("insert", "reopen", "refresh")]
        runs.check(seed, writes == ["insert", "reopen", "refresh"] * 2, f"writes {writes}")  # two passes, no third
        warned = [r.getMessage() for r in caplog.records
                  if r.levelno == logging.WARNING and r.name == inbox.logger.name]
        runs.check(seed, len(warned) == 1 and TRIM_KEY in warned[0] and "pass 2" in warned[0], f"warnings {warned}")
    runs.done()


# Round 4b (W11 lead ruling on the labels): a row the alert opens or reopens shows no labels until the gauge sync
# writes them. The gauge's clear never touches the labels, so a resolved row still carries the last occurrence's
# counts; a late alert that reopens it (the gauge at 0) must not show "N allows left out" while none are. A refresh by
# the alert on an open row keeps the gauge's labels (race B above).

OLD_TRIM = {"allows": 5, "timed": 2, "exact": 3}
OLD_LABELS = {"count": "5", "timed": "2", "exact": "3"}


async def _resolved_with_old_labels(loop: _Loop) -> None:
    """The gauge sync opened the row with 5 allows left out (its mail and chat post sent an hour ago), then the
    bundle fit again and the row resolved, still carrying count 5, timed 2, exact 3."""
    loop.snapshot = {"ready": True, "bundle_trim": dict(OLD_TRIM)}
    assert await inbox.sync_edge_bundle_trimmed() == "trimmed"
    loop.notify(utc_now() - timedelta(hours=1))
    assert loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 1)]
    loop.marks.clear()
    loop.chat_marks.clear()
    loop.gauge(0)
    assert await inbox.sync_edge_bundle_trimmed() == "not_trimmed"
    row = loop.row()
    assert (row["state"], row["count"], row["labels"]) == ("resolved", 1, OLD_LABELS)


def _notify_past_the_cool_down(loop: _Loop) -> None:
    now = utc_now()
    for minutes in (0, 16, 32):
        loop.notify(now + timedelta(minutes=minutes))


@pytest.mark.asyncio
async def test_a_late_alert_reopens_a_resolved_row_with_no_labels_until_the_gauge_writes_them(monkeypatch) -> None:
    loop = _race_loop(monkeypatch, 0)
    await _resolved_with_old_labels(loop)
    # The alert fires late, with the gauge still at 0.
    loop.alerts = [_am_alert()]
    assert await loop.alertmanager() == 1
    row = loop.row()
    assert (row["state"], row["count"]) == ("open", 2)
    assert row["labels"] == {}, row["labels"]  # not the last occurrence's "5 left out"
    _notify_past_the_cool_down(loop)
    assert loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 2)]
    # A gauge tick with nothing left out: open on the alert part only (round 3), still no labels.
    assert await inbox.sync_edge_bundle_trimmed() == "not_trimmed"
    row = loop.row()
    assert (row["state"], row["count"], row["labels"]) == ("open", 2, {})
    assert row[inbox.EDGE_TRIM_ALERT_PART] is True and row[inbox.EDGE_TRIM_GAUGE_PART] is False
    _notify_past_the_cool_down(loop)
    assert loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 2)]


@pytest.mark.asyncio
async def test_a_row_the_alert_reopened_gets_its_labels_from_the_next_gauge_tick(monkeypatch) -> None:
    loop = _race_loop(monkeypatch, 0)
    await _resolved_with_old_labels(loop)
    loop.alerts = [_am_alert()]
    assert await loop.alertmanager() == 1
    assert (loop.state(), loop.row()["count"]) == ("open", 2)
    _notify_past_the_cool_down(loop)
    loop.snapshot = {"ready": True, "bundle_trim": {"allows": 7, "timed": 3, "exact": 4}}
    assert await inbox.sync_edge_bundle_trimmed() == "trimmed"
    row = loop.row()
    assert (row["state"], row["count"]) == ("open", 2)
    assert row["labels"] == {"count": "7", "timed": "3", "exact": "4"}
    assert row[inbox.EDGE_TRIM_ALERT_PART] is True and row[inbox.EDGE_TRIM_GAUGE_PART] is True
    _notify_past_the_cool_down(loop)
    assert loop.marks == loop.chat_marks == [("imm", TRIM_KEY, 2)]  # no second occurrence


# ---------------------------------------------------------------------------------------------------------
# Round 3 (CTO Q2, copy): allows without an end time go first, and the alert no longer says "on every request"


def test_allows_without_an_end_time_go_first_then_timed_ones_each_in_descending_sha256() -> None:
    """A timed allow kept at the edge costs no sidecar call until its end time; a left-out exact allow costs about
    one call per L2 lifetime; a left-out timed one costs a call per request (``cacheable: false``)."""
    exact = [f"e{i:02d}.example-site.com" for i in range(20)]
    timed = [f"t{i:02d}.example-site.com" for i in range(20)]
    order = _bt().trim_order(exact_allow=exact + timed, allow_bloom_domains=exact + timed,
                             allow_expires={h: 1_900_000_000 for h in timed})
    assert [u.kind for u in order] == ["exact"] * 20 + ["timed"] * 20
    assert [u.host for u in order[:20]] == sorted(exact, key=_sha, reverse=True)
    assert [u.host for u in order[20:]] == sorted(timed, key=_sha, reverse=True)
    again = _bt().trim_order(exact_allow=list(reversed(exact + timed)), allow_bloom_domains=list(reversed(timed + exact)),
                             allow_expires={h: 1_900_000_000 for h in reversed(timed)})
    assert again == order


def test_the_copy_says_allows_without_an_end_time_go_first_in_every_copy() -> None:
    import yaml

    value = '{{ $value | printf "%.0f" }}'
    rule = _rule_in(PROM / "alert-rules.yml")
    desc = rule["annotations"]["description"]
    assert "(allows without an end time first)" in desc and "timed allows first" not in desc
    assert "The appliance checks those sites; if that check is down" in desc and "on every request" not in desc
    title, todo = inbox.GUIDANCE["edge.bundle_trimmed"]
    assert "(allows without an end time first)" in todo and "timed allows first" not in todo
    pack = _rule_in(REPO / "monitoring/integrations/prometheus-rules/amastan-rules.yml")
    assert pack["annotations"] == rule["annotations"]
    case = yaml.safe_load((REPO / "tests/prometheus/alert-rules-w11-s05b.test.yml").read_text(encoding="utf-8"))
    fired = [e for t in case["tests"] for a in t["alert_rule_test"] for e in a.get("exp_alerts") or []]
    assert fired and all(e["exp_annotations"] == {"summary": rule["annotations"]["summary"].replace(value, "716"),
                                                  "description": desc.replace(value, "716")} for e in fired)
    for version in ("6.0", "7.0"):
        text = (REPO / f"monitoring/integrations/zabbix/amastan-template-{version}.yaml").read_text(encoding="utf-8")
        assert "timed allows first" not in text and "on every request" not in text


# ---------------------------------------------------------------------------------------------------------
# Round 3 (revocation): removing any allow publishes a new, higher version, so the filter's L2 namespace moves
# (the content hash is taken from the full lists, before the trim). The filter side is
# my-wasm-filter/src/scoped_tests.rs ``s05b_*``.


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario, ratio, timed", [s for s in SCENARIOS if s[0] in ("A", "B")])
async def test_removing_a_left_out_allow_publishes_a_higher_version_with_the_same_kept_set(
    trim_env, monkeypatch, scenario: str, ratio: float, timed: bool
) -> None:
    redis, root = trim_env
    # Every allow in the exact list, so removing one does not pull another into it (that is the exact cap).
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10 * N)
    ref, out, d, limit = await _scenario(monkeypatch, redis, root, ratio, timed)
    before, before_current = _inner(d), _current(d)
    left_timed, left_exact = _dropped(ref, before)
    host = sorted(left_timed or left_exact, key=_sha)[0]
    assert rust_lookup_l1(d, host) == ("Miss", "Miss")
    redis.sets["allow"].discard(host)
    redis.hashes.get(EXPIRY_KEY, {}).pop(f"allow:{host}", None)
    again = await sb.build_edge_policy_snapshot("global")  # same folder, same limit
    assert not again.get("skipped"), again
    after, after_current = _inner(d), _current(d)
    assert int(after["version"]) > int(before["version"]) and after_current["version"] > before_current["version"]
    assert after_current["content_hash"] != before_current["content_hash"]
    # What the edge holds is byte for byte what it held: only the version (the filter's L2 namespace) moved.
    assert {k: v for k, v in after.items() if k != "version"} == {k: v for k, v in before.items() if k != "version"}
    assert after_current["bundle_trim"]["allows"] == before_current["bundle_trim"]["allows"] - 1


@pytest.mark.asyncio
async def test_removing_a_kept_allow_publishes_a_higher_version(trim_env, monkeypatch) -> None:
    redis, root = trim_env
    ref, out, d, limit = await _scenario(monkeypatch, redis, root, 1.003, False)
    before, before_current = _inner(d), _current(d)
    kept = sorted(_decode_exact(before["allow_exact_b64"]))
    host = kept[0]
    assert rust_lookup_l1(d, host) == ("Allow", "AllowExact")
    redis.sets["allow"].discard(host)
    again = await sb.build_edge_policy_snapshot("global")
    assert not again.get("skipped"), again
    after, after_current = _inner(d), _current(d)
    assert int(after["version"]) > int(before["version"]) and after_current["version"] > before_current["version"]
    assert after_current["content_hash"] != before_current["content_hash"]
    assert host not in _decode_exact(after["allow_exact_b64"])
    assert rust_lookup_l1(d, host)[0] != "Allow"


# ---------------------------------------------------------------------------------------------------------
# F4 at every configured cap, through the real builder (opt-in: W11_S05_MEASURE_BUNDLE=1)

MEASURE = os.environ.get("W11_S05_MEASURE_BUNDLE") == "1"


@pytest.mark.skipif(not MEASURE, reason="heavy measurement; set W11_S05_MEASURE_BUNDLE=1")
@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", ["A", "B", "M"])
async def test_f4_the_real_builder_trims_to_the_limit_at_every_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    from sidecar.app.rule_expiry import _field
    from sidecar.tests.test_w11_s05_bundle_size import _field_bytes, _full_scoped_set
    from sidecar.tests.test_w11_s05_bundle_size import _names as cap_names

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    # The configured caps (config.py defaults), as in test_f4_measure_the_bundle_at_every_cap.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 15000000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 7)
    monkeypatch.setattr(sb, "arm_edge_expiry_rebuild", lambda tenant_id="global": None)
    cap = config_mod.EDGE_POLICY_SNAPSHOT_MAX_DOMAINS
    allow, block = cap_names("a", cap), cap_names("b", cap)
    redis = TrimRedis(allow=allow, block=block)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _provide(monkeypatch, _full_scoped_set())
    if scenario in ("B", "M"):
        # B: every allow timed. M (round 3): every second one, so both classes are there.
        future = utc_now() + timedelta(days=365)
        timed_allows = allow if scenario == "B" else sorted(allow)[1::2]
        monkeypatch.setattr(sb, "_load_rule_expiry_map",
                            AsyncMock(return_value={_field("allow", h): future for h in timed_allows}))
    limit = 10 * 1024 * 1024
    t0 = time.perf_counter()
    ref_out, ref_dir = await _build(monkeypatch, redis, tmp_path, "ref")
    t_ref = time.perf_counter() - t0
    assert not ref_out.get("skipped"), ref_out
    ref = _inner(ref_dir)
    t0 = time.perf_counter()
    out, d = await _build(monkeypatch, redis, tmp_path, "trim", limit)
    t_trim = time.perf_counter() - t0
    assert not out.get("skipped"), out
    inner = _inner(d)
    served = _served(inner)
    trim = _current(d)["bundle_trim"]
    print(f"\nF4 trim scenario={scenario} untrimmed={_served(ref)} ({_served(ref) / limit:.4f}) "
          f"trimmed={served} ({served / limit:.4f}) limit={limit} trim={trim} "
          f"build_s untrimmed={t_ref:.2f} trimmed={t_trim:.2f}")
    for k, n in _field_bytes(inner).items():
        print(f"F4 trim field {k}: {n}")
    assert served <= limit < _served(ref)
    for key in (set(ref) | set(inner)) - ALLOW_FIELDS:
        assert inner.get(key) == ref.get(key), key
    assert trim["allows"] > 0
    # Round 3: allows without an end time go first; a timed one goes only once every one of them is out.
    untimed_exact = set(_decode_exact(ref["allow_exact_b64"])) - set(ref.get("allow_expires") or {})
    print(f"F4 trim scenario={scenario} exact allows without an end time={len(untimed_exact)} "
          f"timed entries={len(ref.get('allow_expires') or {})}")
    if trim["timed"]:
        assert trim["exact"] == len(untimed_exact), trim
