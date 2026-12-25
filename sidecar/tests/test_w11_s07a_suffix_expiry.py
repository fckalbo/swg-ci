"""W11 s07a (FINDING W11-SUFFIX-EXPIRY-EDGE, P2): a time-limited wildcard allow ends at the gateway at its end time.

A tenant wildcard base (``swg:active_wildcard_bases``) is compiled into the edge suffix table as a
``CDN_CLASS_TENANT`` allow (``suffix_rules.static_suffix_rules``). The builder leaves an ended base out only when it
builds (``snapshot_builder._wildcard_base_expired``), and the filter timed exact hosts only (``allow_expires``), so a
subdomain under a timed ``*.base`` stayed allowed at the edge for as long as no build ran. The bundle now carries
``suffix_allow_expires`` (base -> unix ms, UTC), which the filter checks for the base that matched (RULING W11 M5/M6,
D2 (a)):

- the builder writes an entry for each base the suffix table carries as a tenant allow and that has an end time;
  with none the field is absent, and the bundle and its content hash are what ef2d016e0 published (golden below);
- the end times are in the content hash when there are any, so a new or moved end time is published;
- the trim never leaves the field out and measures it;
- an unreadable ``swg:rule_expiry`` still skips the build (pinned);
- the contract fixture ``tests/contracts/edge_bundle_suffix_expiry.json`` is built here by the real builder and read
  by ``my-wasm-filter/src/suffix_expiry_tests.rs``. Regenerate it with ``UPDATE_CONTRACT_FIXTURES=1``; without it the
  test only compares.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy import wasm_bundle
from sidecar.app.edge_policy.content_hash import compute_policy_content_hash
from sidecar.app.edge_policy.suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_SHARED,
    CDN_CLASS_TENANT,
    SUFFIX_FORMAT_VERSION,
    SUFFIX_MAGIC,
    VERDICT_ALLOW,
    VERDICT_BLOCK,
)
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis
from sidecar.tests.test_pf23_override_suffix_roundtrip import _exact_hosts_from_b64, _RustBloom

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "tests" / "contracts" / "edge_bundle_suffix_expiry.json"
EXPIRY_KEY = get_tenant_key("swg:rule_expiry", tenant_id="global")
VERSION_KEY = f"{sb._VERSION_COUNTER_PREFIX}global"
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# The build time of every test here (the builder's and rule_expiry's clocks).
T0 = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
PLUS_TWO = timezone(timedelta(hours=2))

BASES = {"timedbase.com", "endedbase.com", "permbase.com", "dedicatedcdn.com", "sharedcdn.com", "mixedbase.com"}
# What ``swg:rule_expiry`` holds for them. ``mixedbase.com`` has both forms: ``*.mixedbase.com`` (the one the decision
# path reads) has ended, ``mixedbase.com`` has not, so the builder keeps the base and the edge takes the earlier end.
LIVE_EXPIRY = {
    "wildcard:*.timedbase.com": (T0 + timedelta(hours=1)).astimezone(PLUS_TWO).isoformat(),
    "wildcard:*.endedbase.com": (T0 - timedelta(hours=1)).isoformat(),
    "wildcard:*.dedicatedcdn.com": (T0 + timedelta(hours=1)).isoformat(),
    "wildcard:*.sharedcdn.com": (T0 + timedelta(hours=2)).isoformat(),
    "wildcard:*.mixedbase.com": (T0 - timedelta(minutes=5)).isoformat(),
    "wildcard:mixedbase.com": (T0 + timedelta(hours=3)).isoformat(),
    "allow:listed.test": (T0 + timedelta(days=1)).isoformat(),
}
LISTS = {"allow": {"listed.test"}, "block": {"blocked.test"}}


def ms(dt: datetime) -> int:
    return (dt - EPOCH) // timedelta(milliseconds=1)


T0_MS = ms(T0)
END = ms(T0 + timedelta(hours=1))


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "live"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 1 << 12)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 3)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", {"dedicatedcdn.com"})
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", {"sharedcdn.com"})
    # Everything else the content hash reads, so the golden values hold on any host.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENFORCE", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SHADOW", False)
    monkeypatch.setattr(config_mod, "WASM_FAIL_OPEN", False)
    monkeypatch.setattr(sb, "feature_entitled", lambda *_a, **_k: False)
    monkeypatch.setattr(sb, "utc_now", lambda: T0)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: T0)
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    # The expiry waiter is not under test here (and would outlive the test loop).
    monkeypatch.setattr(sb, "arm_edge_expiry_rebuild", lambda tenant_id="global": None)
    redis = OverrideAwareRedis(allow=LISTS["allow"], block=LISTS["block"], wildcards=BASES)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


async def _build(monkeypatch, redis, root: Path, name: str, *, expiry: dict[str, str] | None = None,
                 limit: int | None = None):
    """One build into a fresh folder at version 1, so two builds of one input compare byte for byte."""
    out_dir = root / name
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(out_dir))
    redis.kv.pop(VERSION_KEY, None)
    if expiry is not None:
        redis.hashes[EXPIRY_KEY] = dict(expiry)
    if limit is not None:
        monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", limit)
    return await sb.build_edge_policy_snapshot("global"), out_dir


def _outer(policy_dir: Path) -> dict:
    return json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))


def _inner(policy_dir: Path) -> dict:
    return json.loads(_outer(policy_dir)["policy_bundle"])


def _current(policy_dir: Path) -> dict:
    return json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))


def _exact_file(policy_dir: Path) -> dict:
    return json.loads((policy_dir / _current(policy_dir)["files"]["exact"]).read_text(encoding="utf-8"))


def _suffix_entries(inner: dict) -> dict[str, tuple[int, int]]:
    """``suffix_b64`` as ``{suffix: (verdict, cdn_class)}``."""
    raw = base64.standard_b64decode(inner["suffix_b64"])
    magic, fmt, count, _r, _p = struct.unpack_from("<8sHII14s", raw, 0)
    assert (magic, fmt) == (SUFFIX_MAGIC, SUFFIX_FORMAT_VERSION)
    payload = 32 + 8 * count
    out = {}
    for i in range(count):
        off, ln, verdict, cdn_class, _f = struct.unpack_from("<IBBBB", raw, 32 + 8 * i)
        out[raw[payload + off : payload + off + ln].decode("ascii")] = (verdict, cdn_class)
    return out


def _raw_suffix_b64(rules: list[tuple[str, int, int]]) -> str:
    """A ``swg-suffix-v1`` table as written, without the builder's PSL guard (it never writes nested bases)."""
    rules = sorted(rules)
    payload = b"".join(s.encode("ascii") for s, _v, _c in rules)
    index = b""
    off = 0
    for s, verdict, cdn_class in rules:
        index += struct.pack("<IBBBB", off, len(s), verdict, cdn_class, 0)
        off += len(s)
    header = struct.pack("<8sHII14s", SUFFIX_MAGIC, SUFFIX_FORMAT_VERSION, len(rules), 0, b"\x00" * 14)
    return base64.standard_b64encode(header + index + payload).decode("ascii")


# ---------------------------------------------------------------------------------------------------------
# The builder


@pytest.mark.asyncio
async def test_the_builder_writes_an_end_time_only_for_live_tenant_bases(env, monkeypatch) -> None:
    redis, root = env
    out, d = await _build(monkeypatch, redis, root, "live", expiry=LIVE_EXPIRY)
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert inner["suffix_allow_expires"] == {
        "mixedbase.com": ms(T0 - timedelta(minutes=5)),
        "sharedcdn.com": ms(T0 + timedelta(hours=2)),
        "timedbase.com": END,
    }
    assert list(inner["suffix_allow_expires"]) == sorted(inner["suffix_allow_expires"])
    table = _suffix_entries(inner)
    # Ended before the build: not in the table, so no entry either.
    assert "endedbase.com" not in table
    # Untimed: in the table, no entry (permanent).
    assert table["permbase.com"] == (VERDICT_ALLOW, CDN_CLASS_TENANT)
    # Also a static dedicated suffix: compiled as dedicated, so its end time is not written.
    assert table["dedicatedcdn.com"] == (VERDICT_ALLOW, CDN_CLASS_DEDICATED)
    # Also on the shared CDN list: compiled as a tenant allow, so it is timed.
    assert table["sharedcdn.com"] == (VERDICT_ALLOW, CDN_CLASS_TENANT)
    # The disk snapshot carries the same map in the exact file, as it carries allow_expires.
    assert _exact_file(d)["suffix_allow_expires"] == inner["suffix_allow_expires"]
    assert _exact_file(d)["allow_expires"] == inner["allow_expires"] == {"listed.test": ms(T0 + timedelta(days=1))}
    # Nothing private reaches the live manifest.
    assert not [k for k in _current(d) if k.startswith("_")]


def test_end_times_are_unix_ms_in_utc_and_a_naive_time_is_utc(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", {"dedicatedcdn.com"})
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    expiry = {
        "wildcard:*.timedbase.com": datetime(2026, 12, 25, 14, 0, tzinfo=PLUS_TWO),
        "wildcard:*.permbase.com": datetime(2026, 12, 25, 12, 0),
        "wildcard:*.msbase.com": datetime(2026, 12, 25, 12, 0, 0, 999_000, tzinfo=timezone.utc),
        "wildcard:barebase.com": T0,
        "wildcard:*.mixedbase.com": T0 - timedelta(minutes=5),
        "wildcard:mixedbase.com": T0 + timedelta(hours=3),
        "wildcard:*.dedicatedcdn.com": T0,
        "wildcard:*.timed.test": T0,
        "allow:timedbase.com": T0 - timedelta(days=1),
    }
    bases = {"timedbase.com", "permbase.com", "msbase.com", "barebase.com", "mixedbase.com", "dedicatedcdn.com",
             "timed.test", "untimed.com"}
    assert sb._suffix_allow_expires_ms_map(expiry, bases) == {
        "timedbase.com": T0_MS,
        "permbase.com": T0_MS,
        "msbase.com": T0_MS + 999,
        # Only the bare form: still the base's end time.
        "barebase.com": T0_MS,
        # Both forms: the earlier, so the edge never allows past the one the decision path reads.
        "mixedbase.com": ms(T0 - timedelta(minutes=5)),
    }
    assert sb._suffix_allow_expires_ms_map({}, bases) == {}
    assert sb._suffix_allow_expires_ms_map(expiry, set()) == {}


GOLDEN_INPUTS = {
    "no_bases": (set(), {"allow:listed.test": (T0 + timedelta(days=1)).isoformat()}),
    "untimed_ended_and_dedicated_bases": (
        {"permbase.com", "endedbase.com", "dedicatedcdn.com"},
        {
            "wildcard:*.endedbase.com": (T0 - timedelta(hours=1)).isoformat(),
            "wildcard:*.dedicatedcdn.com": (T0 + timedelta(hours=1)).isoformat(),
            "allow:listed.test": (T0 + timedelta(days=1)).isoformat(),
        },
    ),
}
# sha256 of the published ``policy_bundle`` string and the content hash, from the builder at ef2d016e0 on the inputs
# above (W11 s07a tests commit, before the code).
GOLDEN = {
    "no_bases": (
        "598e89e873adabf827aca31d10927d1b1a5eb7a96d3749e28597d8bf0780dc10",
        "ea0a319b6a197d67e71085a0fa4e8bfd54b5d0e4a7a201958887058b7322d5e9",
    ),
    "untimed_ended_and_dedicated_bases": (
        "31d24a9bac5ae543225247e65c5376bc92aebca40e73bedd55053c3d84b971c0",
        "6a98bbc2919f5acf044564ac472524ec9c16d130fd0b4eb1f904f77bf80b4ad1",
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(GOLDEN_INPUTS))
async def test_with_no_timed_base_the_bundle_and_its_hash_are_as_before(env, monkeypatch, name: str) -> None:
    redis, root = env
    bases, expiry = GOLDEN_INPUTS[name]
    redis.sets["wildcards"] = set(bases)
    out, d = await _build(monkeypatch, redis, root, name, expiry=expiry)
    assert not out.get("skipped"), out
    bundle = _outer(d)["policy_bundle"]
    assert "suffix_allow_expires" not in json.loads(bundle)
    assert "suffix_allow_expires" not in _exact_file(d)
    got = (hashlib.sha256(bundle.encode("utf-8")).hexdigest(), _current(d)["content_hash"])
    assert got == GOLDEN[name], got


def test_the_content_hash_moves_only_with_an_end_time() -> None:
    base = dict(
        tenant_id="global",
        allow_bloom_domains=["a.test"],
        block_bloom_domains=["b.test"],
        exact_allow=["a.test"],
        exact_block=["b.test"],
        tenant_wildcard_bases={"timedbase.com"},
        category_licensed=False,
        override_hosts=set(),
    )
    today = compute_policy_content_hash(**base)
    assert compute_policy_content_hash(**base, suffix_allow_expires=None) == today
    assert compute_policy_content_hash(**base, suffix_allow_expires={}) == today
    one = compute_policy_content_hash(**base, suffix_allow_expires={"timedbase.com": END})
    later = compute_policy_content_hash(**base, suffix_allow_expires={"timedbase.com": END + 1})
    assert len({today, one, later}) == 3


@pytest.mark.asyncio
async def test_an_end_time_given_to_a_live_base_publishes_a_new_version(env, monkeypatch) -> None:
    """The same base set and change number with an end time added (or the first build after an upgrade from a
    builder that never wrote one): a new version carries it. Without it the edge kept the base permanent."""
    redis, root = env
    redis.sets["wildcards"] = {"timedbase.com"}
    first, d = await _build(monkeypatch, redis, root, "upgrade", expiry={})
    assert not first.get("skipped"), first
    assert "suffix_allow_expires" not in _inner(d)
    redis.hashes[EXPIRY_KEY] = {"wildcard:*.timedbase.com": LIVE_EXPIRY["wildcard:*.timedbase.com"]}
    second = await sb.build_edge_policy_snapshot("global")
    assert not second.get("skipped"), second
    assert second["version"] > first["version"]
    assert _inner(d)["suffix_allow_expires"] == {"timedbase.com": END}
    # Built again with nothing changed: nothing to publish.
    third = await sb.build_edge_policy_snapshot("global")
    assert third.get("reason") == "content_unchanged", third


class _ExpiryFailsAfterBases(OverrideAwareRedis):
    """``swg:rule_expiry`` reads fail once the builder has read the wildcard bases (its wildcard expiry read)."""

    fail = False

    async def hgetall(self, key):
        if self.fail and "rule_expiry" in str(key):
            raise ConnectionError("redis rule_expiry hash unreachable")
        return await super().hgetall(key)


@pytest.mark.asyncio
async def test_an_unreadable_rule_expiry_for_the_wildcards_skips_the_build(env, monkeypatch, caplog) -> None:
    _redis, root = env
    redis = _ExpiryFailsAfterBases(allow=LISTS["allow"], block=LISTS["block"], wildcards=BASES)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    good, d = await _build(monkeypatch, redis, root, "unreadable", expiry=LIVE_EXPIRY)
    assert not good.get("skipped"), good
    before, before_bundle = _current(d), _outer(d)["policy_bundle"]

    real = sb.load_tenant_wildcard_bases

    async def bases_then_fail(tenant_id: str):
        out = await real(tenant_id)
        redis.fail = True
        return out

    monkeypatch.setattr(sb, "load_tenant_wildcard_bases", bases_then_fail)
    with caplog.at_level("ERROR"):
        skipped = await sb.build_edge_policy_snapshot("global")
    assert skipped.get("skipped") is True and skipped.get("reason") == "rule_expiry_unreadable", skipped
    assert skipped.get("previous_version") == good["version"]
    assert "rule_expiry unreadable for wildcards" in caplog.text
    # Nothing moved: the previous snapshot, and the end times in it, stay live (no heartbeat either).
    assert _current(d) == before
    assert _outer(d)["policy_bundle"] == before_bundle


# ---------------------------------------------------------------------------------------------------------
# The trim


@pytest.mark.asyncio
async def test_the_trim_keeps_the_end_times_whole_and_counts_their_bytes(env, monkeypatch) -> None:
    redis, root = env
    redis.sets["allow"] = {f"a{i:03d}.listed.test" for i in range(40)}
    ref_out, ref_dir = await _build(monkeypatch, redis, root, "ref", expiry=LIVE_EXPIRY)
    assert not ref_out.get("skipped"), ref_out
    ref = _inner(ref_dir)
    field = ref["suffix_allow_expires"]
    without = {k: v for k, v in ref.items() if k != "suffix_allow_expires"}
    # The limit is the size the bundle would have without the field: it fits only if the field is not counted.
    limit = wasm_bundle.served_bundle_bytes(without)
    out, d = await _build(monkeypatch, redis, root, "trim", limit=limit)
    assert not out.get("skipped"), out
    inner = _inner(d)
    assert inner["suffix_allow_expires"] == field
    assert inner["suffix_b64"] == ref["suffix_b64"]
    assert wasm_bundle.served_bundle_bytes(inner) <= limit
    assert _current(d)["bundle_trim"]["allows"] > 0
    assert _current(d)["bundle_trim"]["untrimmed_bytes"] == wasm_bundle.served_bundle_bytes(ref)


@pytest.mark.asyncio
async def test_with_every_allow_left_out_the_end_times_still_count(env, monkeypatch, caplog) -> None:
    redis, root = env
    allows = {f"a{i:03d}.listed.test" for i in range(40)}
    redis.sets["allow"] = set()
    floor_out, floor_dir = await _build(monkeypatch, redis, root, "floor", expiry=LIVE_EXPIRY)
    assert not floor_out.get("skipped"), floor_out
    floor = _inner(floor_dir)
    assert floor["suffix_allow_expires"]
    floor_without_field = wasm_bundle.served_bundle_bytes(
        {k: v for k, v in floor.items() if k != "suffix_allow_expires"}
    )
    redis.sets["allow"] = allows
    with caplog.at_level("ERROR"):
        out, d = await _build(monkeypatch, redis, root, "over", limit=floor_without_field)
    assert out.get("skipped") is True and out.get("reason") == "bundle_over_limit", out
    assert out["floor_bytes"] == wasm_bundle.served_bundle_bytes(floor) > floor_without_field
    assert not (d / "wasm_plugin_config.json").exists()


# ---------------------------------------------------------------------------------------------------------
# Contract fixture (read by my-wasm-filter/src/suffix_expiry_tests.rs)

H = 3_600_000
DAY = 24 * H
# bundle, patch over it, host, time, the filter's L1 answer, why. ``live``: the builder's bundle at T0 with
# LIVE_EXPIRY; ``untimed``: the same bases with no end time (what an older builder publishes); ``inner_ended`` and
# ``outer_ended``: a table with a base under another (``inner.outer.com`` and ``outer.com``), which the builder's
# PSL guard never writes, for the filter's longest-match rule.
A, M = ["Allow", "SuffixAllow"], ["Miss", "Miss"]
CASES: list[tuple[str, dict | None, str, int, list[str], str]] = [
    ("live", None, "x.timedbase.com", T0_MS, A, "live base before its end"),
    ("live", None, "x.timedbase.com", END - 1, A, "one ms before its end"),
    ("live", None, "x.timedbase.com", END, M, "at its end"),
    ("live", None, "x.timedbase.com", END + 1, M, "after its end"),
    ("live", None, "deep.a.timedbase.com", END + DAY, M, "a day after its end, no build since"),
    ("live", None, "X.TimedBase.COM:443", END - 1, A, "case and port, before"),
    ("live", None, "X.TimedBase.COM:443", END, M, "case and port, at the end"),
    ("live", None, "timedbase.com", T0_MS, M, "the apex is not under *.timedbase.com (never a suffix allow)"),
    ("live", None, "x.timedbase.com.", T0_MS, M, "trailing dot: no suffix match today (BE-W07), the sidecar decides"),
    ("live", None, "x.permbase.com", T0_MS + 3650 * DAY, A, "untimed base: no entry, permanent"),
    ("live", None, "x.dedicatedcdn.com", END + 1, A, "a dedicated suffix: no entry, never timed"),
    ("live", None, "x.sharedcdn.com", T0_MS + 2 * H - 1, A, "on the shared list too: a tenant allow, timed"),
    ("live", None, "x.sharedcdn.com", T0_MS + 2 * H, M, "on the shared list too: ended"),
    ("live", None, "x.endedbase.com", T0_MS, M, "ended before the build: not in the table"),
    ("live", None, "x.mixedbase.com", T0_MS, M, "two expiry fields: the earlier, ended one counts"),
    ("live", None, "listed.test", T0_MS, ["Allow", "AllowExact"], "a timed exact allow: allow_expires, unchanged"),
    ("live", None, "listed.test", T0_MS + DAY, M, "a timed exact allow: ended"),
    ("untimed", None, "x.timedbase.com", END + DAY, A, "no field (an older builder): permanent, as before"),
    ("untimed", None, "x.endedbase.com", T0_MS, A, "no field (an older builder): in the table, as before"),
    ("live", {"suffix_allow_expires": {"timedbase.com": "soon"}}, "x.timedbase.com", T0_MS, M, "malformed: a word"),
    ("live", {"suffix_allow_expires": {"timedbase.com": None}}, "x.timedbase.com", T0_MS, M, "malformed: null"),
    ("live", {"suffix_allow_expires": {"timedbase.com": -1}}, "x.timedbase.com", T0_MS, M, "malformed: negative"),
    ("live", {"suffix_allow_expires": {"timedbase.com": {}}}, "x.timedbase.com", T0_MS, M, "malformed: an object"),
    ("live", {"suffix_allow_expires": {"timedbase.com": ""}}, "x.timedbase.com", T0_MS, M, "malformed: empty"),
    ("live", {"suffix_allow_expires": {"timedbase.com": str(END)}}, "x.timedbase.com", END - 1, A,
     "a numeric string is read as ms: before"),
    ("live", {"suffix_allow_expires": {"timedbase.com": str(END)}}, "x.timedbase.com", END, M,
     "a numeric string is read as ms: at the end"),
    ("live", {"suffix_allow_expires": {"TimedBase.COM.": END}}, "x.timedbase.com", END - 1, A, "key case and dot"),
    ("live", {"suffix_allow_expires": {"TimedBase.COM.": END}}, "x.timedbase.com", END, M, "key case and dot: ended"),
    ("live", {"suffix_allow_expires": {}}, "x.timedbase.com", END + DAY, A, "an empty object: as absent"),
    ("inner_ended", None, "x.inner.outer.com", END - 1, A, "longer base, before its end"),
    ("inner_ended", None, "x.inner.outer.com", END, M, "longer base ended: the shorter, untimed one does not stand in"),
    ("inner_ended", None, "x.outer.com", END, A, "the shorter base is untimed"),
    ("outer_ended", None, "x.inner.outer.com", END, A, "the longer base is untimed: the shorter one's end is not its"),
    ("outer_ended", None, "x.outer.com", END, M, "the shorter base ended"),
    ("outer_ended", None, "inner.outer.com", END, M, "inner.outer.com itself matches outer.com"),
]
REFUSED: list[tuple[dict, str]] = [
    ({"suffix_allow_expires": "timedbase.com"}, "a string"),
    ({"suffix_allow_expires": []}, "an array"),
    ({"suffix_allow_expires": [{"timedbase.com": END}]}, "an array of objects"),
    ({"suffix_allow_expires": 5}, "a number"),
    ({"suffix_allow_expires": True}, "a boolean"),
    ({"suffix_allow_expires": None}, "null"),
]


async def _build_fixture(env, monkeypatch) -> dict:
    redis, root = env
    out, live_dir = await _build(monkeypatch, redis, root, "fx-live", expiry=LIVE_EXPIRY)
    assert not out.get("skipped"), out
    untimed_expiry = {k: v for k, v in LIVE_EXPIRY.items() if not k.startswith("wildcard:")}
    out, untimed_dir = await _build(monkeypatch, redis, root, "fx-untimed", expiry=untimed_expiry)
    assert not out.get("skipped"), out
    live, untimed = _inner(live_dir), _inner(untimed_dir)
    nested = _raw_suffix_b64([("inner.outer.com", VERDICT_ALLOW, CDN_CLASS_TENANT),
                              ("outer.com", VERDICT_ALLOW, CDN_CLASS_TENANT)])
    inner_ended = {**live, "suffix_b64": nested, "suffix_allow_expires": {"inner.outer.com": END}}
    outer_ended = {**live, "suffix_b64": nested, "suffix_allow_expires": {"outer.com": END}}
    return {
        "_comment": (
            "W11 s07a contract fixture (FINDING W11-SUFFIX-EXPIRY-EDGE). Written by "
            "sidecar/tests/test_w11_s07a_suffix_expiry.py (UPDATE_CONTRACT_FIXTURES=1) from the real snapshot "
            "builder; read by my-wasm-filter/src/suffix_expiry_tests.rs. Do not edit by hand. live: built at "
            "built_at_ms with rule_expiry; untimed: the same bases without wildcard end times (field absent); "
            "inner_ended / outer_ended: live with a nested tenant table the builder never writes (PSL guard), for "
            "the longest-match rule. A case applies its patch over its bundle's top-level keys; l1 is "
            "lookup_l1_at(host, now_ms). A refused patch makes try_parse_plugin_policy fail."
        ),
        "built_at_ms": T0_MS,
        "rule_expiry": dict(sorted(LIVE_EXPIRY.items())),
        "wildcard_bases": sorted(BASES),
        "lists": {"allow": sorted(LISTS["allow"]), "block": sorted(LISTS["block"]),
                  "dedicated": ["dedicatedcdn.com"], "shared": ["sharedcdn.com"]},
        "bundles": {"live": live, "untimed": untimed, "inner_ended": inner_ended, "outer_ended": outer_ended},
        "cases": [
            {"bundle": b, "patch": patch, "host": host, "now_ms": now, "l1": l1, "why": why}
            for b, patch, host, now, l1, why in CASES
        ],
        "refused": [{"bundle": "live", "patch": patch, "why": why} for patch, why in REFUSED],
    }


@pytest.mark.asyncio
async def test_contract_fixture_is_what_the_builder_writes(env, monkeypatch) -> None:
    built = await _build_fixture(env, monkeypatch)
    text = json.dumps(built, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if os.environ.get("UPDATE_CONTRACT_FIXTURES") == "1":
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(text, encoding="utf-8")
    assert FIXTURE.is_file(), f"missing {FIXTURE}; run with UPDATE_CONTRACT_FIXTURES=1"
    assert FIXTURE.read_text(encoding="utf-8") == text, "fixture is stale; rerun with UPDATE_CONTRACT_FIXTURES=1"


_NUMERIC = re.compile(r"[+-]?[0-9]+")
_U64 = 2**64


def _expiry_value(value) -> int | None:
    """``parse_allow_expire_value`` (policy_snapshot.rs): a number or numeric string is ms; anything else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value < _U64 else None
    if isinstance(value, float):
        return int(value) if value >= 0 else None
    if isinstance(value, str) and _NUMERIC.fullmatch(value.strip()):
        n = int(value.strip())
        return n if 0 <= n < _U64 else None
    return None


def _key(raw: str) -> str:
    return raw.strip().lower().rstrip(".")


def _suffix_ends(inner: dict) -> dict[str, int | None]:
    """``parse_suffix_allow_expires``: absent is empty; present and not an object (null too) is refused; a repeated
    key keeps the earlier end (a malformed one first)."""
    if "suffix_allow_expires" not in inner:
        return {}
    raw = inner["suffix_allow_expires"]
    if not isinstance(raw, dict):
        raise ValueError("suffix_allow_expires is not an object")
    out: dict[str, int | None] = {}
    for base, value in raw.items():
        key = _key(base)
        if not key:
            continue
        end = _expiry_value(value)
        if key in out:
            prev = out[key]
            end = None if prev is None or end is None else min(prev, end)
        out[key] = end
    return out


def _edge_l1(inner: dict, authority: str, now_ms: int) -> list[str]:
    """Python reading of ``PolicySnapshot::lookup_l1_at`` (policy_snapshot.rs) for these bundles (ASCII hosts)."""
    host = authority.rsplit("@", 1)[-1].split(":", 1)[0].strip().lower()
    bits, hashes = int(inner["bloom_bits"]), int(inner["bloom_hashes"])

    def in_bloom(field: str) -> bool:
        raw = inner.get(field)
        return bool(raw) and _RustBloom(base64.standard_b64decode(raw), size_bits=bits,
                                        num_hashes=hashes).might_contain(host)

    if host in _exact_hosts_from_b64(inner.get("override_exact_b64")):
        return ["Miss", "Override"]
    table = _suffix_entries(inner)
    candidates = [host[i + 1 :] for i, ch in enumerate(host) if ch == "." and host[i + 1 :]]
    hit = next(((c, *table[c]) for c in candidates if c in table), None)  # the first candidate is the longest
    if hit and hit[1] == VERDICT_BLOCK:
        return ["Block", "SuffixBlock"]
    if host in _exact_hosts_from_b64(inner.get("block_exact_b64")):
        return ["Block", "BlockExact"]
    if in_bloom("block_bloom_b64"):
        return ["Miss", "BlockBloom"]
    allow_ends = {_key(k): _expiry_value(v) for k, v in (inner.get("allow_expires") or {}).items()}
    key = _key(host)
    sibling = key[4:] if key.startswith("www.") else f"www.{key}"
    entry = allow_ends.get(key, allow_ends.get(sibling, "absent"))
    host_active = entry == "absent" or (entry is not None and entry > now_ms)
    if hit and hit[1] == VERDICT_ALLOW and hit[2] in (CDN_CLASS_DEDICATED, CDN_CLASS_TENANT):
        end = _suffix_ends(inner).get(hit[0], "absent") if hit[2] == CDN_CLASS_TENANT else "absent"
        if host_active and (end == "absent" or (end is not None and end > now_ms)):
            return ["Allow", "SuffixAllow"]
    if host in _exact_hosts_from_b64(inner.get("allow_exact_b64")) and host_active:
        return ["Allow", "AllowExact"]
    if in_bloom("allow_bloom_b64") and host_active:
        return ["Allow", "AllowBloom"]
    return ["Miss", "Miss"]


def _fixture_bundle(fx: dict, case: dict) -> dict:
    return {**fx["bundles"][case["bundle"]], **(case.get("patch") or {})}


def test_contract_fixture_cases_match_a_python_reading_of_the_filter() -> None:
    fx = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert len(fx["cases"]) >= 30
    for case in fx["cases"]:
        assert _edge_l1(_fixture_bundle(fx, case), case["host"], case["now_ms"]) == case["l1"], case
    for case in fx["refused"]:
        with pytest.raises(ValueError):
            _suffix_ends(_fixture_bundle(fx, case))
    live, untimed = fx["bundles"]["live"], fx["bundles"]["untimed"]
    assert "suffix_allow_expires" not in untimed
    # The two builds differ only by the end times: the field, the ended base left out of the table, the hash.
    differ = {k for k in set(live) | set(untimed) if live.get(k) != untimed.get(k)}
    assert differ == {"suffix_allow_expires", "suffix_b64"}, differ
    assert set(_suffix_entries(untimed)) - set(_suffix_entries(live)) == {"endedbase.com"}


def test_the_compact_stack_up_snapshot_keeps_the_end_times_with_the_suffix_table() -> None:
    """``stack-prepare`` embeds a compact bundle in the Envoy config (``sidecar-helper.py wasm``): it keeps the suffix
    table, so it keeps the tenant bases' end times with it."""
    from sidecar.app.wasm_yaml_compact import compact_policy_bundle_inner, compact_wasm_payload_for_envoy_yaml

    inner = {"version": 3, "suffix_b64": "U1dHU1VGMQAB", "bloom_bits": 64, "bloom_hashes": 3,
             "suffix_allow_expires": {"timedbase.com": END}}
    assert compact_policy_bundle_inner(inner) == inner
    outer = compact_wasm_payload_for_envoy_yaml({"policy_dir": "/etc/envoy/policy", "policy_bundle": json.dumps(inner)})
    assert json.loads(outer["policy_bundle"])["suffix_allow_expires"] == {"timedbase.com": END}
    del inner["suffix_allow_expires"]
    assert "suffix_allow_expires" not in compact_policy_bundle_inner(inner)
