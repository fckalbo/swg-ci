"""W2-PF23 round 2: upgrade republish, outer content_hash, disk override file.

Round-1 review findings (P2 / P3):
- content_hash did not cover bloom-index math / bundle field set, so a code-only
  upgrade left pre-fix bloom bytes (and no override_exact_b64) until a policy edit.
- write_wasm_plugin_config never wrote content_hash on the outer Wasm config, so
  GET /edge-policy/bundle always returned content_hash=null.
- Disk snapshot files omitted override_exact; load_from_dir therefore ignored overrides.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.app.edge_policy import bundle_route, snapshot_builder as sb
from sidecar.app.edge_policy.content_hash import compute_policy_content_hash
from sidecar.app.edge_policy.version_rule import publish_new_version
from sidecar.tests.test_pf21_override_edge_snapshot import (
    OverrideAwareRedis,
    _admin_override_write,
    _build,
)
from sidecar.tests.test_pf23_override_suffix_roundtrip import _plugin_inner, rust_lookup_l1

WASM = Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["service"])


def _legacy_content_hash(
    *,
    tenant_id: str,
    allow_bloom_domains: list[str],
    block_bloom_domains: list[str],
    exact_allow: list[str],
    exact_block: list[str],
    tenant_wildcard_bases: set[str],
    category_licensed: bool,
    override_hosts: set[str] | None = None,
) -> str:
    """Fingerprint as shipped before snapshot_format_version (no format field)."""
    payload = {
        "tenant_id": tenant_id,
        "allow_bloom": sorted(allow_bloom_domains),
        "block_bloom": sorted(block_bloom_domains),
        "exact_allow": exact_allow,
        "exact_block": exact_block,
        "tenant_wildcard_bases": sorted(tenant_wildcard_bases),
        "override_hosts": sorted(override_hosts or ()),
        "bloom_bits": config_mod.EDGE_POLICY_BLOOM_BITS,
        "bloom_hashes": config_mod.EDGE_POLICY_BLOOM_HASHES,
        "category_licensed": category_licensed,
        "enforce": config_mod.EDGE_POLICY_ENFORCE,
        "shadow": config_mod.EDGE_POLICY_SHADOW,
        "fail_open": config_mod.fail_open_on_degraded(wasm=True),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    redis = OverrideAwareRedis(allow={"allowed.example", "other.example"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


def test_snapshot_format_version_changes_content_hash() -> None:
    """P2: content hash must cover a snapshot format version (bloom math + bundle fields)."""
    from sidecar.app.edge_policy import content_hash as ch

    assert hasattr(ch, "SNAPSHOT_FORMAT_VERSION")
    assert int(ch.SNAPSHOT_FORMAT_VERSION) >= 2

    kwargs = dict(
        tenant_id="global",
        allow_bloom_domains=["a.com"],
        block_bloom_domains=["bad.com"],
        exact_allow=["a.com"],
        exact_block=["bad.com"],
        tenant_wildcard_bases=set(),
        category_licensed=False,
        override_hosts={"fonts.gstatic.com"},
    )
    legacy = _legacy_content_hash(**kwargs)
    current = compute_policy_content_hash(**kwargs)
    assert current != legacy
    assert publish_new_version(
        {"ready": True, "content_hash": legacy, "policy_generation": 3},
        current,
        3,
    )


@pytest.mark.asyncio
async def test_upgrade_with_unchanged_inputs_republishes_override_bundle(env) -> None:
    """P2: previous-format hash on disk + same Redis inputs → new version with override_exact_b64."""
    redis, policy_dir = env
    await _admin_override_write(redis, "fonts.gstatic.com", "rbi")

    # Inputs the builder will see (override also lands in block_bloom for legacy filters).
    allow_bloom = ["allowed.example", "other.example"]
    block_bloom = ["fonts.gstatic.com"]
    exact_allow = ["allowed.example", "other.example"]
    exact_block: list[str] = []
    legacy = _legacy_content_hash(
        tenant_id="global",
        allow_bloom_domains=allow_bloom,
        block_bloom_domains=block_bloom,
        exact_allow=exact_allow,
        exact_block=exact_block,
        tenant_wildcard_bases=set(),
        category_licensed=False,
        override_hosts={"fonts.gstatic.com"},
    )
    # Match generation so only the content-hash (format version) forces republish.
    gen_key = get_tenant_key("swg:policy_generation", tenant_id="global")
    gen = int(redis.kv.get(gen_key, "0") or "0")
    # Plant a "ready" previous snapshot hashed with the old algorithm (no format version).
    (policy_dir / "current.json").write_text(
        json.dumps(
            {
                "ready": True,
                "tenant_id": "global",
                "version": 7,
                "content_hash": legacy,
                "policy_generation": gen,
                "built_at": "2026-01-01T00:00:00+00:00",
                "files": {"exact": "global-v7.exact.json"},
            }
        ),
        encoding="utf-8",
    )
    redis.kv["swg:edge_policy:version:global"] = "7"

    out = await _build()
    assert not out.get("skipped"), out
    assert out.get("version", 0) > 7

    inner = _plugin_inner(policy_dir)
    assert inner.get("override_exact_b64"), "upgrade publish must carry override_exact_b64"
    assert inner.get("block_bloom_b64"), "upgrade publish must carry (wrapped) bloom bytes"
    verdict, kind = rust_lookup_l1(policy_dir, "fonts.gstatic.com")
    assert verdict == "Miss"
    assert kind in {"Override", "BlockBloom"}

    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["content_hash"] != legacy
    assert current["files"].get("override_exact_bin"), current["files"]
    assert (policy_dir / current["files"]["override_exact_bin"]).is_file()


@pytest.mark.asyncio
async def test_wasm_plugin_config_and_bundle_route_carry_content_hash(env, monkeypatch) -> None:
    """P3: outer wasm_plugin_config.json and /edge-policy/bundle expose content_hash."""
    redis, policy_dir = env
    await _admin_override_write(redis, "allowed.example", "block")
    out = await _build()
    assert not out.get("skipped"), out

    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert outer.get("content_hash"), "write_wasm_plugin_config must copy content_hash onto outer"
    assert outer["content_hash"] == current["content_hash"]

    monkeypatch.setattr(bundle_route, "_live_ai_guard", AsyncMock(return_value=None))
    monkeypatch.setattr(sb, "effective_http_ports", AsyncMock(return_value=[80, 443]))
    monkeypatch.setattr(sb, "effective_connect_ports", AsyncMock(return_value=[443]))
    bundle_route._SNAPSHOT_CACHE.clear()
    req = MagicMock()
    req.headers = {}
    body = await bundle_route.edge_policy_bundle(req, WASM)
    assert body["content_hash"] == current["content_hash"]
    assert body["content_hash"] is not None
