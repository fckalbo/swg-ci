"""W11 slice 5, round 2 (W11 lead review F4, CTO ruling W11 S5 F5): the edge bundle against the Wasm fetch limit.

- the limit here is the filter's (``MAX_BUNDLE_FETCH_BODY`` in my-wasm-filter/src/policy_snapshot.rs);
- ``served_bundle_bytes`` bounds what ``/edge-policy/bundle`` really sends, and the shipped AI catalogue fits the
  envelope reserve;
- F5: a build over the limit is never published and never silent (counter, error log, gauge, the change stays
  uncovered so EdgePolicyChangeLag fires); from 90 % of the limit on, a warning; ``applied.py`` shows a gateway
  that refused an answer (``bundle_over_limit``);
- F4: the real builder with every list at its configured cap and a full scoped set (10 000 exact, 10 000
  suffixes, 10 000 fallbacks). Heavy, so only with ``W11_S05_MEASURE_BUNDLE=1``; it prints the byte counts.
"""

from __future__ import annotations

import json
import os
import re
from datetime import timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.responses import JSONResponse

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.ai_pack.catalogue import guard_plugin_payload, load_catalogue
from sidecar.app.auth import Identity
from sidecar.app.edge_policy import applied as applied_mod
from sidecar.app.edge_policy import bundle_route
from sidecar.app.edge_policy import scoped_set as ss
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy import wasm_bundle
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis
from sidecar.tests.test_w11_s05_scoped_set import PROVIDER, _current, _inner, _provide, env  # noqa: F401

REPO = Path(__file__).resolve().parents[2]
FILTER_SNAPSHOT_RS = REPO / "my-wasm-filter" / "src" / "policy_snapshot.rs"
WASM = Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["service"])


def test_the_fetch_limit_is_the_filters() -> None:
    src = FILTER_SNAPSHOT_RS.read_text(encoding="utf-8")
    m = re.search(r"pub const MAX_BUNDLE_FETCH_BODY: usize = ([0-9 *_]+);", src)
    assert m, "MAX_BUNDLE_FETCH_BODY not found in policy_snapshot.rs"
    value = 1
    for factor in m.group(1).split("*"):
        value *= int(factor.strip().replace("_", ""))
    assert value == wasm_bundle.MAX_BUNDLE_FETCH_BODY == 10 * 1024 * 1024
    assert 0 < wasm_bundle.BUNDLE_SIZE_WARN_FRACTION < 1
    assert wasm_bundle.BUNDLE_ENVELOPE_RESERVE_BYTES < wasm_bundle.MAX_BUNDLE_FETCH_BODY // 100


def _route_body_bytes(body: dict) -> int:
    return len(JSONResponse(content=body).body)


@pytest.mark.asyncio
async def test_served_bundle_bytes_bounds_what_the_route_sends(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _redis, policy_dir = env
    _provide(monkeypatch, PROVIDER)
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    inner = _inner(policy_dir)
    assert sb.swg_edge_bundle_bytes._value.get() == wasm_bundle.served_bundle_bytes(inner)
    monkeypatch.setattr(bundle_route, "_live_ai_guard", AsyncMock(return_value=None))
    monkeypatch.setattr(sb, "effective_http_ports", AsyncMock(return_value=[80, 443]))
    monkeypatch.setattr(sb, "effective_connect_ports", AsyncMock(return_value=[443]))
    req = MagicMock()
    req.headers = {}
    body = await bundle_route.edge_policy_bundle(req, WASM)
    assert body["bundle"] == inner
    sent = _route_body_bytes(body)
    assert sent <= wasm_bundle.served_bundle_bytes(inner)
    assert wasm_bundle.served_bundle_bytes(inner) - sent < wasm_bundle.BUNDLE_ENVELOPE_RESERVE_BYTES


def test_the_shipped_ai_catalogue_and_full_port_lists_fit_the_envelope_reserve() -> None:
    cat = load_catalogue()
    every_app_blocked = [{"id": a.id, "hosts": list(a.hosts), "mode": "block", "fail_mode": "closed"} for a in cat.apps]
    ports = list(range(65535 - 64, 65535))
    envelope = {
        "ai_guard": guard_plugin_payload(cat, enabled=True, apps_policy=every_app_blocked),
        "http_ports": ports,
        "connect_ports": ports,
        "version": 2**63 - 1,
        "content_hash": "sha256:" + "f" * 64,
        "path_hash_key": "f" * 64,
        "appeal_base_url": "https://" + "a" * 240 + ".example:65535",
        "bundle": None,
    }
    size = _route_body_bytes(envelope)
    print(f"envelope bytes (shipped catalogue, {len(cat.apps)} apps blocked, 64+64 ports): {size}")
    assert size < wasm_bundle.BUNDLE_ENVELOPE_RESERVE_BYTES


# ---------------------------------------------------------------------------------------------------------
# F5: over the limit, never published and never silent


def _limit_from_real_size(monkeypatch: pytest.MonkeyPatch, pick) -> list[int]:
    """Measure the real bundle, then set the limit to ``pick(size)`` before the builder compares."""
    seen: list[int] = []
    real = wasm_bundle.served_bundle_bytes_for_l1_payload

    def measure(*args, **kwargs) -> int:
        size = real(*args, **kwargs)
        seen.append(size)
        monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", pick(size))
        return size

    monkeypatch.setattr(wasm_bundle, "served_bundle_bytes_for_l1_payload", measure)
    return seen


@pytest.mark.asyncio
async def test_a_bundle_over_the_limit_is_not_published_and_the_change_stays_uncovered(
    env, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    _redis, policy_dir = env
    good = await sb.build_edge_policy_snapshot("global")
    assert not good.get("skipped"), good
    before, before_inner = _current(policy_dir), _inner(policy_dir)
    counter = sb.swg_edge_bundle_over_limit_total._value.get()
    covered = AsyncMock()
    monkeypatch.setattr(sb, "raise_covered_change_number", covered)
    patched = AsyncMock()
    monkeypatch.setattr(sb, "apply_wasm_plugin_envoy_patch", patched)
    seen = _limit_from_real_size(monkeypatch, lambda size: size - 1)

    _provide(monkeypatch, PROVIDER)
    with caplog.at_level("ERROR"):
        out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True and out.get("reason") == "bundle_over_limit", out
    assert out["bundle_bytes"] == seen[0] == out["limit_bytes"] + 1
    assert out["previous_version"] == good["version"]
    assert sb.swg_edge_bundle_over_limit_total._value.get() == counter + 1
    assert sb.swg_edge_bundle_bytes._value.get() == seen[0]
    assert "bundle_over_limit" in caplog.text and "over the Wasm filter's" in caplog.text
    # Nothing published: the previous snapshot stays live, no Envoy patch, and the change is not covered, so
    # swg_edge_snapshot_change_lag_seconds rises (EdgePolicyChangeLag, alert-rules.yml, reaches the inbox).
    assert _current(policy_dir) == before
    assert _inner(policy_dir) == before_inner
    covered.assert_not_called()
    patched.assert_not_called()


@pytest.mark.asyncio
async def test_a_first_bundle_over_the_limit_publishes_nothing(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _redis, policy_dir = env
    _limit_from_real_size(monkeypatch, lambda size: size // 2)
    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True and out.get("reason") == "bundle_over_limit", out
    assert out["previous_version"] is None
    assert not (policy_dir / "current.json").is_file()
    assert not (policy_dir / "wasm_plugin_config.json").is_file()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fraction, warned",
    [(1.0, True), (0.95, True), (0.9, True), (0.89, False), (0.5, False)],
)
async def test_from_ninety_percent_of_the_limit_the_build_warns_and_still_publishes(
    env, monkeypatch: pytest.MonkeyPatch, caplog, fraction: float, warned: bool
) -> None:
    _redis, policy_dir = env
    seen = _limit_from_real_size(monkeypatch, lambda size: int(size / fraction))
    counter = sb.swg_edge_bundle_over_limit_total._value.get()
    with caplog.at_level("WARNING"):
        out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    assert wasm_bundle.served_bundle_bytes(_inner(policy_dir)) == seen[0]
    assert sb.swg_edge_bundle_over_limit_total._value.get() == counter
    assert ("of the Wasm filter's" in caplog.text) is warned, (fraction, caplog.text)


def test_the_size_rule_at_its_edges(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", 1000)
    monkeypatch.setattr(sb, "read_snapshot_status", lambda tid: {"version": 4})
    with caplog.at_level("WARNING"):
        assert sb._bundle_size_skip("global", 5, 1000) is None
        assert sb._bundle_size_skip("global", 5, 900) is None
    assert caplog.text.count("of the Wasm filter's") == 2
    caplog.clear()
    with caplog.at_level("WARNING"):
        assert sb._bundle_size_skip("global", 5, 899) is None
    assert "of the Wasm filter's" not in caplog.text
    skip = sb._bundle_size_skip("global", 5, 1001)
    assert skip == {"skipped": True, "reason": "bundle_over_limit", "version": 5, "previous_version": 4,
                    "bundle_bytes": 1001, "limit_bytes": 1000}


# ---------------------------------------------------------------------------------------------------------
# F5, gateway side: applied.py


def test_bundle_over_limit_from_stats() -> None:
    assert applied_mod.parse_bundle_limit_from_stats("wasm.swg_wasm_bundle_over_limit: 1\n") == {
        "bundle_over_limit": True
    }
    assert applied_mod.parse_bundle_limit_from_stats("wasm.swg_wasm_bundle_over_limit: 0\n") == {
        "bundle_over_limit": False
    }
    for unknown in ("wasm.amastan_policy_applied_version: 3\n", "", None):
        assert applied_mod.parse_bundle_limit_from_stats(unknown) == {"bundle_over_limit": None}, unknown


@pytest.mark.asyncio
async def test_the_gateway_row_shows_bundle_over_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_stats(base: str) -> str | None:
        if "envoy-a" in base:
            return "amastan_policy_applied_version: 7\nswg_wasm_bundle_over_limit: 1\n"
        return "amastan_policy_applied_version: 7\nswg_wasm_bundle_over_limit: 0\n"

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", fake_stats)
    monkeypatch.setattr(applied_mod, "published_policy_version", lambda: 7)
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: True)
    applied_mod._behind_since.clear()
    out = await applied_mod.collect_gateway_applied(
        envoy_a_base="http://envoy-a:9901", envoy_b_base="http://envoy-b:9901"
    )
    by_id = {r["id"]: r for r in out["gateways"]}
    assert by_id["envoy_a"]["bundle_over_limit"] is True
    assert by_id["envoy_b"]["bundle_over_limit"] is False


# ---------------------------------------------------------------------------------------------------------
# F4: the real builder at every configured cap (opt-in: W11_S05_MEASURE_BUNDLE=1)

MEASURE = os.environ.get("W11_S05_MEASURE_BUNDLE") == "1"


def _names(prefix: str, n: int) -> set[str]:
    # 27 to 29 bytes each: a typical registrable name with one label in front.
    return {f"{prefix}{i:06d}.example-site.com" for i in range(n)}


def _full_scoped_set() -> ss.ScopedSet:
    exact = frozenset(f"app{i:05d}.portal-example.com" for i in range(ss.MAX_SCOPED_SUFFIXES // 2))
    return ss.ScopedSet(
        # 5 000 names, each with its www sibling: 10 000 exact entries.
        exact_hosts=exact,
        suffixes=frozenset(f"team{i:05d}.corp-example.com" for i in range(ss.MAX_SCOPED_SUFFIXES)),
        fallback={h: "allow" if i % 2 else "block"
                  for i, h in enumerate(sorted(exact | {f"www.{h}" for h in exact}))},
        rev=2**31,
    )


def _field_bytes(inner: dict) -> dict[str, int]:
    return {k: len(json.dumps({k: v}, separators=(",", ":"))) - 2 for k, v in sorted(inner.items())}


@pytest.mark.skipif(not MEASURE, reason="heavy measurement; set W11_S05_MEASURE_BUNDLE=1")
@pytest.mark.asyncio
async def test_f4_measure_the_bundle_at_every_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    # The configured caps (config.py defaults), stated so an env override cannot shrink the measurement.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 15000000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 7)
    cap = config_mod.EDGE_POLICY_SNAPSHOT_MAX_DOMAINS
    allow, block = _names("a", cap), _names("b", cap)
    redis = OverrideAwareRedis(allow=allow, block=block)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _provide(monkeypatch, _full_scoped_set())
    # Scenario B: every allow host is a timed allow (allow_expires), through the same builder.
    timed = os.environ.get("W11_S05_MEASURE_TIMED") == "1"
    if timed:
        from sidecar.app.rule_expiry import _field
        from sidecar.app.util.timezone import utc_now

        future = utc_now() + timedelta(days=365)
        monkeypatch.setattr(sb, "_load_rule_expiry_map",
                            AsyncMock(return_value={_field("allow", d): future for d in allow}))
    # Measure past the limit: the builder's own check is what is being sized here.
    monkeypatch.setattr(wasm_bundle, "MAX_BUNDLE_FETCH_BODY", 1 << 40)
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    outer = json.loads((tmp_path / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    inner = json.loads(outer["policy_bundle"])
    served = wasm_bundle.served_bundle_bytes(inner)
    limit = 10 * 1024 * 1024
    print(f"\nF4 scenario={'B (timed allows)' if timed else 'A'} allow={len(allow)} block={len(block)}")
    print(f"F4 policy_bundle bytes={len(outer['policy_bundle'])} served_bound={served} limit={limit} "
          f"ratio={served / limit:.3f}")
    for k, n in _field_bytes(inner).items():
        print(f"F4 field {k}: {n}")
    assert served > 0
