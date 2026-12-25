"""W11 slice 5 (plan §3.2): the scoped-host set in the edge bundle, sidecar side.

- serialiser (``edge_policy/scoped_set.py``): empty set adds nothing; normalisation; never drops a host silently;
- builder: an empty provider leaves the bundle and its content hash as today; a scoped set is published; an
  unreadable or invalid one skips the build (previous snapshot stays live);
- ``applied.py``: per-gateway ``scoped_supported`` / ``scoped_rev`` / ``scoped_unreadable``;
- the contract fixture ``tests/contracts/edge_bundle_scoped.json`` (T-C-01/T-C-02), built here by the real
  snapshot builder and read by ``my-wasm-filter/src/scoped_tests.rs``. Regenerate it with
  ``UPDATE_CONTRACT_FIXTURES=1``; without it the test only compares.
"""

from __future__ import annotations

import base64
import json
import os
import struct
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy import applied as applied_mod
from sidecar.app.edge_policy import scoped_set as ss
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.content_hash import compute_policy_content_hash
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "tests" / "contracts" / "edge_bundle_scoped.json"


def _decode_exact(b64: str) -> list[str]:
    raw = base64.standard_b64decode(b64)
    magic, fmt, count, _flags, _pad = struct.unpack_from("<8sHII14s", raw, 0)
    assert (magic, fmt) == (b"SWGEXCT1", 1)
    payload = 32 + 8 * count
    hosts = []
    for i in range(count):
        off, ln, _a, _b, _c = struct.unpack_from("<IBBBB", raw, 32 + 8 * i)
        hosts.append(raw[payload + off : payload + off + ln].decode("ascii"))
    return hosts


# ---------------------------------------------------------------------------------------------------------
# Serialiser


def test_empty_set_serialises_to_nothing() -> None:
    assert ss.scoped_bundle_fields(ss.EMPTY_SCOPED_SET) == {}
    assert ss.scoped_bundle_fields(ss.ScopedSet(rev=0)) == {}


@pytest.mark.asyncio
async def test_default_provider_is_empty() -> None:
    assert await ss.scoped_set_provider("global") == ss.EMPTY_SCOPED_SET
    assert await ss.load_scoped_bundle_fields("global") == {}


def test_fields_are_normalised_sorted_and_carry_the_www_sibling() -> None:
    out = ss.scoped_bundle_fields(
        ss.ScopedSet(
            exact_hosts=frozenset({"Shop.Example.COM.", "Bücher.example", "intranet", "www.portal.test"}),
            suffixes=frozenset({"Corp.Test", "example.org."}),
            fallback={"shop.example.com": "allow", "FB-Block.test": "block"},
            rev=7,
        )
    )
    assert set(out) == {"scoped_exact_b64", "scoped_suffix", "scoped_rev", "scoped_fallback"}
    assert out["scoped_rev"] == 7
    exact = _decode_exact(out["scoped_exact_b64"])
    assert exact == sorted(exact)
    assert set(exact) == {
        "shop.example.com",
        "www.shop.example.com",
        "xn--bcher-kva.example",
        "www.xn--bcher-kva.example",
        "intranet",
        "www.portal.test",
        "portal.test",
    }
    assert out["scoped_suffix"] == ["corp.test", "example.org"]
    assert out["scoped_fallback"] == {"fb-block.test": "block", "shop.example.com": "allow"}
    # Deterministic: the same set is the same bytes.
    again = ss.scoped_bundle_fields(
        ss.ScopedSet(
            exact_hosts=frozenset({"intranet", "www.portal.test", "Bücher.example", "Shop.Example.COM."}),
            suffixes=frozenset({"example.org", "corp.test"}),
            fallback={"fb-block.test": "block", "shop.example.com": "allow"},
            rev=7,
        )
    )
    assert again == out


@pytest.mark.parametrize(
    "bad",
    [
        ss.ScopedSet(exact_hosts=frozenset({"*.example.com"}), rev=1),
        ss.ScopedSet(exact_hosts=frozenset({"under_score.example"}), rev=1),
        ss.ScopedSet(exact_hosts=frozenset({""}), rev=1),
        ss.ScopedSet(exact_hosts=frozenset({"a..b"}), rev=1),
        ss.ScopedSet(exact_hosts=frozenset({"a" * 64 + ".example"}), rev=1),
        ss.ScopedSet(suffixes=frozenset({".corp.test"}), rev=1),
        ss.ScopedSet(suffixes=frozenset(f"s{i}.example" for i in range(ss.MAX_SCOPED_SUFFIXES + 1)), rev=1),
        ss.ScopedSet(fallback={"x.test": "maybe"}, rev=1),
        ss.ScopedSet(fallback={"x.test": "ALLOW"}, rev=1),
        ss.ScopedSet(fallback={"X.test": "allow", "x.test": "block"}, rev=1),
        ss.ScopedSet(exact_hosts=frozenset({"x.test"}), rev=0),
        ss.ScopedSet(fallback={"x.test": "allow"}, rev=0),
        ss.ScopedSet(exact_hosts=frozenset({"x.test"}), rev=-1),
        ss.ScopedSet(exact_hosts=frozenset({"x.test"}), rev=True),
        ss.ScopedSet(exact_hosts=frozenset({"x.test"}), rev="7"),  # type: ignore[arg-type]
    ],
)
def test_a_set_the_edge_cannot_carry_is_refused_whole(bad: ss.ScopedSet) -> None:
    with pytest.raises(ss.ScopedSetInvalid):
        ss.scoped_bundle_fields(bad)


def test_the_suffix_cap_is_reached_not_exceeded() -> None:
    out = ss.scoped_bundle_fields(
        ss.ScopedSet(suffixes=frozenset(f"s{i}.example" for i in range(ss.MAX_SCOPED_SUFFIXES)), rev=2)
    )
    assert len(out["scoped_suffix"]) == ss.MAX_SCOPED_SUFFIXES


def test_rev_only_is_carried() -> None:
    assert ss.scoped_bundle_fields(ss.ScopedSet(rev=3)) == {"scoped_rev": 3}


def test_content_hash_moves_only_with_a_scoped_set() -> None:
    base = dict(
        tenant_id="global",
        allow_bloom_domains=set(),
        block_bloom_domains=set(),
        exact_allow=["a.test"],
        exact_block=["b.test"],
        tenant_wildcard_bases=set(),
        category_licensed=False,
        override_hosts=set(),
    )
    today = compute_policy_content_hash(**base)
    assert compute_policy_content_hash(**base, scoped=None) == today
    assert compute_policy_content_hash(**base, scoped={}) == today
    s7 = compute_policy_content_hash(**base, scoped={"scoped_rev": 7, "scoped_suffix": ["corp.test"]})
    s8 = compute_policy_content_hash(**base, scoped={"scoped_rev": 8, "scoped_suffix": ["corp.test"]})
    assert len({today, s7, s8}) == 3


# ---------------------------------------------------------------------------------------------------------
# Builder


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 64)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 3)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", {"example.org"})
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    redis = OverrideAwareRedis(
        allow={"allowed.test", "allowlisted-scoped.test"},
        block={"blocked.test", "blocklisted-scoped.test"},
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


def _inner(policy_dir: Path) -> dict:
    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    return json.loads(outer["policy_bundle"])


def _current(policy_dir: Path) -> dict:
    return json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))


PROVIDER = ss.ScopedSet(
    exact_hosts=frozenset(
        {
            "scoped.test",
            "shop.example.com",
            "Bücher.example",
            "allowlisted-scoped.test",
            "blocklisted-scoped.test",
            "fb-allow.test",
            "fb-block.test",
            "intranet",
        }
    ),
    suffixes=frozenset({"corp.test", "example.org"}),
    fallback={
        "fb-allow.test": "allow",
        "fb-block.test": "block",
        "blocklisted-scoped.test": "allow",
        "example.org": "allow",
    },
    rev=7,
)


def _provide(monkeypatch: pytest.MonkeyPatch, value) -> None:
    async def provider(tenant_id: str) -> ss.ScopedSet:
        assert tenant_id == "global"
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(ss, "scoped_set_provider", provider)


@pytest.mark.asyncio
async def test_empty_provider_builds_todays_bundle(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _redis, policy_dir = env
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    inner = _inner(policy_dir)
    assert not [k for k in inner if k.startswith("scoped")]
    # A rebuild hashes with scoped=None and finds today's hash: nothing to publish.
    hash_today = _current(policy_dir)["content_hash"]
    calls = []
    real = sb.compute_policy_content_hash

    def spy(**kw):
        calls.append(kw.get("scoped"))
        return real(**kw)

    monkeypatch.setattr(sb, "compute_policy_content_hash", spy)
    again = await sb.build_edge_policy_snapshot("global")
    assert again.get("reason") == "content_unchanged", again
    assert again.get("content_hash") == hash_today
    assert calls == [None]


@pytest.mark.asyncio
async def test_a_scoped_set_is_published_and_moves_the_version(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _redis, policy_dir = env
    first = await sb.build_edge_policy_snapshot("global")
    assert not first.get("skipped"), first
    _provide(monkeypatch, PROVIDER)
    second = await sb.build_edge_policy_snapshot("global")
    assert not second.get("skipped"), second
    assert second["version"] != first["version"]
    inner = _inner(policy_dir)
    assert inner["scoped_rev"] == 7
    assert inner["scoped_suffix"] == ["corp.test", "example.org"]
    assert "scoped.test" in _decode_exact(inner["scoped_exact_b64"])
    assert "www.scoped.test" in _decode_exact(inner["scoped_exact_b64"])
    assert inner["scoped_fallback"]["fb-block.test"] == "block"
    # The lists are still there beside it.
    assert inner["allow_exact_b64"] and inner["block_exact_b64"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        ss.ScopedSetUnreadable("identity_rules store unreachable"),
        ss.ScopedSet(exact_hosts=frozenset({"*.bad.test"}), rev=1),
        ss.ScopedSet(suffixes=frozenset(f"s{i}.example" for i in range(ss.MAX_SCOPED_SUFFIXES + 1)), rev=1),
    ],
)
async def test_an_unreadable_scoped_set_skips_the_build(env, monkeypatch, caplog, failure) -> None:
    _redis, policy_dir = env
    _provide(monkeypatch, PROVIDER)
    good = await sb.build_edge_policy_snapshot("global")
    assert not good.get("skipped"), good
    before = _current(policy_dir)
    before_inner = _inner(policy_dir)
    counter = sb.swg_edge_scoped_set_unreadable_total._value.get()

    _provide(monkeypatch, failure)
    with caplog.at_level("ERROR"):
        skipped = await sb.build_edge_policy_snapshot("global")
    assert skipped.get("skipped") is True
    assert skipped.get("reason") == "scoped_set_unreadable"
    assert skipped.get("previous_version") == good["version"]
    assert sb.swg_edge_scoped_set_unreadable_total._value.get() == counter + 1
    assert "scoped-host set unreadable" in caplog.text
    # Nothing moved: the previous snapshot and its scoped set stay live (no heartbeat either).
    assert _current(policy_dir) == before
    assert _inner(policy_dir) == before_inner


@pytest.mark.asyncio
async def test_an_unreadable_scoped_set_without_a_previous_snapshot_publishes_nothing(env, monkeypatch) -> None:
    _redis, policy_dir = env
    _provide(monkeypatch, ss.ScopedSetUnreadable("not ready"))
    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True and out.get("reason") == "scoped_set_unreadable"
    assert not (policy_dir / "current.json").is_file()
    assert not (policy_dir / "wasm_plugin_config.json").is_file()


@pytest.mark.asyncio
async def test_a_provider_bug_is_not_swallowed(env, monkeypatch) -> None:
    _provide(monkeypatch, RuntimeError("provider bug"))
    with pytest.raises(RuntimeError, match="provider bug"):
        await sb.build_edge_policy_snapshot("global")


# ---------------------------------------------------------------------------------------------------------
# applied.py: per-gateway scoped capability


def test_scoped_capability_from_stats() -> None:
    body = (
        "wasm.amastan_policy_applied_version: 12\n"
        "wasm.swg_wasm_scoped_supported: 1\n"
        "wasm.swg_wasm_scoped_rev: 7\n"
        "wasm.swg_wasm_scoped_unreadable: 0\n"
    )
    assert applied_mod.parse_scoped_capability_from_stats(body) == {
        "scoped_supported": True,
        "scoped_rev": 7,
        "scoped_unreadable": 0,
    }
    old_filter = "wasm.amastan_policy_applied_version: 12\n"
    for unknown in (old_filter, "", None, "wasm.swg_wasm_scoped_supported: 0\n"):
        out = applied_mod.parse_scoped_capability_from_stats(unknown)
        assert out["scoped_supported"] is False, unknown
    assert applied_mod.parse_scoped_capability_from_stats(old_filter)["scoped_rev"] is None
    failing = "swg_wasm_scoped_supported: 1\nswg_wasm_scoped_rev: 0\nswg_wasm_scoped_unreadable: 5\n"
    assert applied_mod.parse_scoped_capability_from_stats(failing)["scoped_unreadable"] == 5
    # A longer stat name is not this one.
    assert applied_mod.parse_gauge_from_stats("x.swg_wasm_scoped_rev_old: 9\n", "swg_wasm_scoped_rev") is None


@pytest.mark.asyncio
async def test_collect_gateway_applied_reports_scoped_per_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_stats(base: str) -> str | None:
        if "envoy-a" in base:
            return "amastan_policy_applied_version: 7\nswg_wasm_scoped_supported: 1\nswg_wasm_scoped_rev: 4\n"
        return "amastan_policy_applied_version: 7\n"

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", fake_stats)
    monkeypatch.setattr(applied_mod, "published_policy_version", lambda: 7)
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: True)
    applied_mod._behind_since.clear()
    out = await applied_mod.collect_gateway_applied(
        envoy_a_base="http://envoy-a:9901", envoy_b_base="http://envoy-b:9901"
    )
    by_id = {r["id"]: r for r in out["gateways"]}
    assert (by_id["envoy_a"]["scoped_supported"], by_id["envoy_a"]["scoped_rev"]) == (True, 4)
    assert (by_id["envoy_b"]["scoped_supported"], by_id["envoy_b"]["scoped_rev"]) == (False, None)

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", AsyncMock(return_value=None))
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: False)
    out = await applied_mod.collect_gateway_applied(
        envoy_a_base="http://envoy-a:9901", envoy_b_base="http://envoy-b:9901"
    )
    assert out["gateways"][0]["scoped_supported"] is False
    assert out["gateways"][0]["scoped_rev"] is None


# ---------------------------------------------------------------------------------------------------------
# Contract fixture (T-C-01 / T-C-02)

# host, request options, scoped (in the set), plan with the set, plan without it (old bundle), fallback on
# sidecar failure, why. Plans: the Rust `Decision` (classify_upload = Classify{large_upload: true}).
CASES: list[tuple[str, dict, bool, str, str, str, str]] = [
    ("scoped.test", {}, True, "classify", "classify", "degraded", "exact"),
    ("scoped.test", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "exact: cached allow not read"),
    ("scoped.test", {"l2": "block"}, True, "classify", "l2_block", "degraded", "exact: cached block not read"),
    ("www.scoped.test", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "www sibling added by builder"),
    ("SCOPED.TEST:80", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "case and port"),
    ("scoped.test.", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "trailing dot"),
    # Round 2 (CTO ruling W11 S5, F2): an authority with userinfo is never decided at the edge (round 1: l2_allow
    # without the set).
    ("alice@scoped.test", {"l2": "allow"}, True, "classify", "classify", "degraded",
     "userinfo is not the host; never decided at the edge (F2)"),
    ("sub.scoped.test", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "exact is not a suffix"),
    ("evilscoped.test", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "not a label boundary"),
    ("scoped.test.evil.test", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "prefix is not a match"),
    ("corp.test", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "suffix covers its apex"),
    ("a.corp.test", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "suffix one label down"),
    ("deep.x.y.corp.test", {}, True, "classify", "classify", "degraded", "suffix several labels down"),
    ("a.corp.test", {"path": "/app.js", "l2_static": "allow"}, True, "classify", "l2_allow", "degraded",
     "static shortcut skipped"),
    ("evilcorp.test", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "suffix label boundary"),
    ("corp.test.evil.test", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "suffix is at the end"),
    ("shop.example.com", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "exact subdomain"),
    ("example.com", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "parent of an exact host"),
    ("bücher.example", {}, True, "classify", "classify", "degraded", "IDN host, Unicode"),
    ("xn--bcher-kva.example", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "IDN host, punycode"),
    ("XN--BCHER-KVA.EXAMPLE", {}, True, "classify", "classify", "degraded", "IDN host, upper case"),
    ("allowlisted-scoped.test", {}, True, "classify", "l1_allow", "degraded", "L1 allow + scoped"),
    ("allowed.test", {}, False, "l1_allow", "l1_allow", "degraded", "L1 allow, not scoped"),
    # Round 2 (F1): a scoped L1 block goes to the sidecar whatever enforce is (round 1: l1_block).
    ("blocklisted-scoped.test", {"enforce": False}, True, "classify", "l1_block", "degraded",
     "L1 block + scoped, enforce off: the sidecar decides (F1); fallback allow never opens the block"),
    ("blocklisted-scoped.test", {"l2": "block"}, True, "classify", "l2_block", "degraded",
     "L1 block + scoped, enforce on: sidecar"),
    ("blocked.test", {"enforce": False}, False, "l1_block", "l1_block", "degraded", "L1 block, not scoped"),
    ("fb-allow.test", {}, True, "classify", "classify", "allow", "fallback allow"),
    ("FB-Allow.test:80", {}, True, "classify", "classify", "allow", "fallback host normalised"),
    ("fb-block.test", {"l2": "allow"}, True, "classify", "l2_allow", "block", "fallback block"),
    ("example.org", {"l2": "allow"}, True, "classify", "l2_allow", "allow", "suffix apex with its own fallback"),
    ("www.example.org", {}, True, "classify", "l1_allow", "degraded",
     "L1 suffix allow + scoped suffix; no fallback of its own"),
    ("intranet", {"l2": "allow"}, True, "classify", "l2_allow", "degraded", "single-label host"),
    ("intranet:8080", {}, True, "refuse_port", "refuse_port", "degraded", "refused port comes first"),
    ("scoped.test", {"method": "POST", "content_length": "71680"}, True, "classify_upload", "classify_upload",
     "degraded", "large upload keeps its path"),
    ("198.51.100.7", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "IP literal"),
    ("unlisted.test", {"l2": "allow"}, False, "l2_allow", "l2_allow", "degraded", "control"),
    # Round 2 (F2): userinfo and unparseable authorities.
    ("x:y@blocked.test", {"enforce": False, "l2": "allow"}, False, "classify", "classify", "degraded",
     "userinfo over an L1 block: the sidecar decides on the true host (F2)"),
    ("x:y@allowed.test", {}, False, "classify", "classify", "degraded", "userinfo over an L1 allow: never L1 allow (F2)"),
    ("@scoped.test", {"l2": "allow"}, True, "refuse_port", "refuse_port", "degraded",
     "unparseable: empty userinfo is refused at the edge (F2)"),
    ("scoped.test:99999", {}, True, "refuse_port", "refuse_port", "degraded", "bad port: refused"),
    ("x%3Ay@scoped.test", {"l2": "allow"}, True, "classify", "classify", "degraded",
     "percent in the userinfo is not decoded: true host after the last @, never cached (F2)"),
]

# Patches over the scoped part of the bundle; the filter must fail the whole scoped set closed. ``suffix_count``
# n replaces scoped_suffix with s0.example .. s{n-1}.example (kept out of the file: 10 001 names).
MALFORMED: list[dict] = [
    {"patch": {"scoped_exact_b64": "%%%not base64%%%"}, "reason": "scoped_exact_b64", "why": "bad base64"},
    {"patch": {"scoped_exact_b64": "U1dHRVhDVDEBAA=="}, "reason": "scoped_exact_b64", "why": "truncated swg-exact-v1"},
    {"patch": {"scoped_exact_b64": 12}, "reason": "scoped_exact_b64", "why": "wrong type"},
    {"patch": {"scoped_suffix": "corp.test"}, "reason": "scoped_suffix", "why": "not an array"},
    {"patch": {"scoped_suffix": ["*.corp.test"]}, "reason": "scoped_suffix", "why": "wildcard is not a name"},
    {"patch": {}, "suffix_count": ss.MAX_SCOPED_SUFFIXES + 1, "reason": "scoped_suffix", "why": "over the 10 000 cap"},
    {"patch": {"scoped_rev": "7"}, "reason": "scoped_rev", "why": "revision as a string"},
    {"patch": {"scoped_rev": -7}, "reason": "scoped_rev", "why": "negative revision"},
    {"patch": {"scoped_rev": None}, "reason": "scoped_rev", "why": "hosts without a revision"},
    {"patch": {"scoped_fallback": {"fb-allow.test": "maybe"}}, "reason": "scoped_fallback",
     "why": "unknown fallback verdict"},
]


def _scoped_mirror(inner: dict, authority: str, l1_block: frozenset[str] = frozenset()) -> tuple[bool, str]:
    """Python reading of the fixture bundle: (in the set, exact-host fallback). Mirrors scoped_hosts.rs.

    An L1-blocked host keeps today's degraded path: a fallback never opens it.
    """
    host = authority.rsplit("@", 1)[-1]
    host = host.split(":", 1)[0]
    host = ss.normalize_hostname_idna(host).rstrip(".").lower()
    exact = set(_decode_exact(inner["scoped_exact_b64"])) if inner.get("scoped_exact_b64") else set()
    suffixes = set(inner.get("scoped_suffix") or [])
    labels = host.split(".")
    scoped = host in exact or any(".".join(labels[i:]) in suffixes for i in range(len(labels)))
    fallback = "degraded"
    if scoped and host not in l1_block:
        fallback = (inner.get("scoped_fallback") or {}).get(host, "degraded")
    return scoped, fallback


def _strip_volatile(inner: dict) -> dict:
    return {k: v for k, v in inner.items() if k not in {"built_at"}}


async def _build_fixture(policy_dir: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    old = await sb.build_edge_policy_snapshot("global")
    assert not old.get("skipped"), old
    old_bundle = _inner(policy_dir)
    _provide(monkeypatch, PROVIDER)
    new = await sb.build_edge_policy_snapshot("global")
    assert not new.get("skipped"), new
    bundle = _inner(policy_dir)
    cases = []
    for host, opts, scoped, plan, unscoped_plan, fallback, why in CASES:
        case = {"host": host, "method": opts.get("method", "GET"), "path": opts.get("path", "/"),
                "enforce": opts.get("enforce", True), "l2": opts.get("l2"), "l2_static": opts.get("l2_static"),
                "content_length": opts.get("content_length"), "scoped": scoped, "plan": plan,
                "unscoped_plan": unscoped_plan, "fallback": fallback, "why": why}
        cases.append(case)
    return {
        "_comment": (
            "W11-S05 contract fixture T-C-01/T-C-02. Written by sidecar/tests/test_w11_s05_scoped_set.py "
            "(UPDATE_CONTRACT_FIXTURES=1) from the real snapshot builder; read by "
            "my-wasm-filter/src/scoped_tests.rs. Do not edit by hand. A malformed entry with suffix_count n "
            "sets scoped_suffix to s0.example .. s{n-1}.example over its patch."
        ),
        "provider": {
            "exact": sorted(PROVIDER.exact_hosts),
            "suffixes": sorted(PROVIDER.suffixes),
            "fallback": dict(sorted(PROVIDER.fallback.items())),
            "rev": PROVIDER.rev,
        },
        "lists": {
            "allow": ["allowed.test", "allowlisted-scoped.test"],
            "block": ["blocked.test", "blocklisted-scoped.test"],
            "suffix_allow_dedicated": ["example.org"],
        },
        "bundle": _strip_volatile(bundle),
        "old_bundle": _strip_volatile(old_bundle),
        "cases": cases,
        "malformed": MALFORMED,
    }


@pytest.mark.asyncio
async def test_contract_fixture_is_what_the_builder_writes(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _redis, policy_dir = env
    built = await _build_fixture(policy_dir, monkeypatch)
    text = json.dumps(built, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if os.environ.get("UPDATE_CONTRACT_FIXTURES") == "1":
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(text, encoding="utf-8")
    assert FIXTURE.is_file(), f"missing {FIXTURE}; run with UPDATE_CONTRACT_FIXTURES=1"
    assert FIXTURE.read_text(encoding="utf-8") == text, "fixture is stale; rerun with UPDATE_CONTRACT_FIXTURES=1"


def test_contract_fixture_scoped_and_fallback_columns_match_the_bundle() -> None:
    fx = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert len(fx["cases"]) >= 30
    l1_block = frozenset(fx["lists"]["block"])
    for case in fx["cases"]:
        assert _scoped_mirror(fx["bundle"], case["host"], l1_block) == (case["scoped"], case["fallback"]), case
        assert _scoped_mirror(fx["old_bundle"], case["host"]) == (False, "degraded"), case
    assert not [k for k in fx["old_bundle"] if k.startswith("scoped")]
    assert fx["bundle"]["scoped_rev"] == fx["provider"]["rev"]
    # Old bundle and new bundle differ only by the scoped fields and the version (content hash).
    differ = {k for k in set(fx["bundle"]) | set(fx["old_bundle"]) if fx["bundle"].get(k) != fx["old_bundle"].get(k)}
    assert differ <= {"version", "scoped_exact_b64", "scoped_suffix", "scoped_rev", "scoped_fallback"}, differ
