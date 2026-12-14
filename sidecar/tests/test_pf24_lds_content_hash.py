"""W2-PF24 / N15: a policy-only snapshot must not rewrite listeners.yaml (F-308 regression).

Attempt 9: PR 177 put ``content_hash`` on the outer Wasm config so ``/edge-policy/bundle``
could serve it. ``_outer_wasm_fields`` still treated every non-``policy_bundle`` key as
structural, so each list/override change looked like an LDS update. QA saw 22 listener
updates and 21 draining copies under a 100-change burst (anon 313 → 487 MiB of 512).

Invariant: per-snapshot outer keys (``policy_bundle``, ``content_hash``, …) never force an
LDS rewrite. The HTTP bundle remains the authority for those values.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.edge_policy import bundle_route, snapshot_builder as sb
from sidecar.app.edge_policy import wasm_envoy_patch as patch_mod
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload
from sidecar.tests.test_pf21_override_edge_snapshot import (
    OverrideAwareRedis,
    _admin_override_write,
    _build,
)

# Named once in product code after the fix; tests pin the contract here first.
# path_hash_key rotates with the edge generation (W3-W F-159) and must not rewrite LDS.
_PER_SNAPSHOT_OUTER_KEYS = frozenset({"policy_bundle", "content_hash", "path_hash_key"})

WASM = Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["service"])


def _seed_listeners_from_wasm(policy_dir: Path, listeners: Path) -> str:
    """Write listeners.yaml the way a structural patch would (compact outer line)."""
    wasm_cfg = policy_dir / "wasm_plugin_config.json"
    compact = patch_mod._compact_wasm_line(wasm_cfg)
    listeners.write_text(f"value: |\n  {compact}\n", encoding="utf-8")
    return compact


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(tmp_path / "listeners.yaml"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_PATCH_SCRIPT", "")
    monkeypatch.setattr(config_mod, "ENVOY_YAML_PATH", "")
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    # Stable JWT so snapshot rebuilds do not look like a structural token change.
    monkeypatch.setattr(
        "sidecar.app.edge_policy.wasm_bundle.resolve_classify_service_token",
        lambda existing: (existing or "hdr.payload.sig"),
    )
    redis = OverrideAwareRedis(allow={"allowed.example", "other.example"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


def _differing_outer_keys(a: dict, b: dict) -> set[str]:
    keys = set(a) | set(b)
    return {k for k in keys if a.get(k) != b.get(k)}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutate",
    [
        "blocklist",
        "override",
        "suffix",
    ],
)
async def test_pf24_snapshot_only_policy_change_skips_lds(
    env, monkeypatch: pytest.MonkeyPatch, mutate: str
) -> None:
    """Block / override / suffix-only edits: outer fields match and listeners.yaml is not rewritten."""
    redis, policy_dir = env
    listeners = policy_dir / "listeners.yaml"
    wasm_cfg = policy_dir / "wasm_plugin_config.json"

    out1 = await _build()
    assert not out1.get("skipped"), out1
    outer1 = json.loads(wasm_cfg.read_text(encoding="utf-8"))
    assert outer1.get("content_hash"), "PR 177 puts content_hash on the outer config"
    _seed_listeners_from_wasm(policy_dir, listeners)
    before = listeners.read_text(encoding="utf-8")

    if mutate == "blocklist":
        redis.sets["block"].add("blocked.example")
    elif mutate == "override":
        await _admin_override_write(redis, "allowed.example", "block")
    else:
        # Must be a registered domain (not a PSL) so the suffix compiler keeps it.
        redis.sets["wildcards"].add("customsuffix.net")

    # Rebuild without auto-patch so we can assert the LDS gate before any write.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", False)
    out2 = await _build()
    assert not out2.get("skipped"), out2
    outer2 = json.loads(wasm_cfg.read_text(encoding="utf-8"))
    assert outer2["content_hash"] != outer1["content_hash"]

    assert patch_mod.listeners_outer_fields_match(wasm_cfg, listeners) is True, (
        "snapshot-only change must leave structural outer fields unchanged for LDS"
    )

    write_count = {"n": 0}
    real_write = patch_mod.write_text_atomic

    def counting_write(path: Path, content: str) -> None:
        write_count["n"] += 1
        real_write(path, content)

    monkeypatch.setattr(patch_mod, "write_text_atomic", counting_write)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)

    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=out2.get("version"))
    assert result.get("ok") is True, result
    assert result.get("skipped_reload") is True
    assert result.get("reason") in ("policy_via_http_refresh", "wasm_yaml_unchanged", "lds_coalesced")
    assert write_count["n"] == 0, (
        f"expected 0 listeners.yaml writes for a {mutate}-only change, got {write_count['n']}"
    )
    assert listeners.read_text(encoding="utf-8") == before


@pytest.mark.asyncio
async def test_pf24_structural_outer_change_still_rewrites_listeners(
    env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real outer change (file_scan_enabled / block_texts) must still patch listeners.yaml."""
    redis, policy_dir = env
    listeners = policy_dir / "listeners.yaml"
    wasm_cfg = policy_dir / "wasm_plugin_config.json"

    out = await _build()
    assert not out.get("skipped"), out
    _seed_listeners_from_wasm(policy_dir, listeners)
    before = listeners.read_text(encoding="utf-8")

    outer = json.loads(wasm_cfg.read_text(encoding="utf-8"))
    outer["file_scan_enabled"] = not bool(outer.get("file_scan_enabled"))
    # Keep content_hash so this is not confused with a snapshot-only bump.
    wasm_cfg.write_text(json.dumps(outer), encoding="utf-8")

    write_count = {"n": 0}
    real_write = patch_mod.write_text_atomic

    def counting_write(path: Path, content: str) -> None:
        write_count["n"] += 1
        real_write(path, content)

    monkeypatch.setattr(patch_mod, "write_text_atomic", counting_write)

    assert patch_mod.listeners_outer_fields_match(wasm_cfg, listeners) is False
    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=out.get("version"))
    assert result.get("ok") is True, result
    assert result.get("skipped_reload") is not True
    assert write_count["n"] == 1
    assert listeners.read_text(encoding="utf-8") != before
    assert "file_scan_enabled" in listeners.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_pf24_drift_guard_differing_outer_keys_are_per_snapshot_only(env) -> None:
    """Any outer key that moves between two policy-only snapshots must be in the named set."""
    redis, policy_dir = env
    wasm_cfg = policy_dir / "wasm_plugin_config.json"

    out1 = await _build()
    assert not out1.get("skipped"), out1
    outer1 = json.loads(wasm_cfg.read_text(encoding="utf-8"))

    redis.sets["block"].add("drift-host.example")
    await _admin_override_write(redis, "other.example", "rbi")
    redis.sets["wildcards"].add("driftsuffix.net")

    out2 = await _build()
    assert not out2.get("skipped"), out2
    outer2 = json.loads(wasm_cfg.read_text(encoding="utf-8"))

    differing = _differing_outer_keys(outer1, outer2)
    assert differing, "two different policy snapshots must differ somewhere on the outer config"
    assert differing <= _PER_SNAPSHOT_OUTER_KEYS, (
        f"unexpected structural outer drift {differing - _PER_SNAPSHOT_OUTER_KEYS}; "
        f"per-snapshot set is {_PER_SNAPSHOT_OUTER_KEYS}"
    )
    # Product must name the same set in one place (added by the fix).
    named = getattr(patch_mod, "PER_SNAPSHOT_WASM_OUTER_KEYS", None)
    if named is None:
        from sidecar.app.edge_policy import wasm_bundle as bundle_mod

        named = getattr(bundle_mod, "PER_SNAPSHOT_WASM_OUTER_KEYS", None)
    assert named == _PER_SNAPSHOT_OUTER_KEYS, (
        "PER_SNAPSHOT_WASM_OUTER_KEYS must name policy_bundle, content_hash, and path_hash_key"
    )


@pytest.mark.asyncio
async def test_pf24_bundle_route_serves_new_content_hash_after_snapshot_only_change(
    env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HTTP /edge-policy/bundle must keep serving the live content_hash (PR 177's reason)."""
    redis, policy_dir = env
    wasm_cfg = policy_dir / "wasm_plugin_config.json"
    listeners = policy_dir / "listeners.yaml"

    out1 = await _build()
    assert not out1.get("skipped"), out1
    hash1 = json.loads(wasm_cfg.read_text(encoding="utf-8"))["content_hash"]
    _seed_listeners_from_wasm(policy_dir, listeners)

    redis.sets["block"].add("hash-host.example")
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", False)
    out2 = await _build()
    assert not out2.get("skipped"), out2
    hash2 = json.loads(wasm_cfg.read_text(encoding="utf-8"))["content_hash"]
    assert hash2 and hash2 != hash1

    # Snapshot-only: listeners must not need a rewrite for the new hash.
    assert patch_mod.listeners_outer_fields_match(wasm_cfg, listeners) is True

    monkeypatch.setattr(bundle_route, "_live_ai_guard", AsyncMock(return_value=None))
    monkeypatch.setattr(sb, "effective_http_ports", AsyncMock(return_value=[80, 443]))
    monkeypatch.setattr(sb, "effective_connect_ports", AsyncMock(return_value=[443]))
    bundle_route._SNAPSHOT_CACHE.clear()
    req = MagicMock()
    req.headers = {}
    body = await bundle_route.edge_policy_bundle(req, WASM)
    assert body["content_hash"] == hash2


def test_pf24_content_hash_alone_must_not_break_outer_field_match(tmp_path: Path) -> None:
    """Unit pin of N15: two outers that differ only in content_hash must match for LDS."""
    suffix = b"SWGSUF1\x00" + b"\x00" * 24
    a = build_wasm_plugin_config_payload(version=1, suffix_bytes=suffix, content_hash="aaa")
    a["classify_jwt"] = "tok"
    b = dict(a)
    b["content_hash"] = "bbb"
    b["policy_bundle"] = build_wasm_plugin_config_payload(
        version=2, suffix_bytes=suffix + b"x", content_hash="bbb"
    )["policy_bundle"]

    wasm_cfg = tmp_path / "wasm_plugin_config.json"
    wasm_cfg.write_text(json.dumps(b), encoding="utf-8")
    # listeners seeded from a (old hash / old bundle stripped by compact line).
    compact = {k: v for k, v in a.items() if k != "policy_bundle"}
    # Current (buggy) compact still embeds content_hash; seed as a prior structural write would.
    listeners = tmp_path / "listeners.yaml"
    listeners.write_text(
        "value: |\n  " + json.dumps(compact, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    assert patch_mod.listeners_outer_fields_match(wasm_cfg, listeners) is True
