"""W4-H: timed allow stops at the edge when expires_at passes even if sidecar is down.

The published snapshot carries allow_expires (domain → unix ms). Wasm / policy
lookup must treat a past expiry as Miss without waiting for a rebuild.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rule_expiry
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.tests.test_edge_snapshot_rule_expiry import TENANT, _exact
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis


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
    redis = OverrideAwareRedis(allow={"keep.example", "timed.example"})

    async def hget(key, field):
        return (redis.hashes.get(key) or {}).get(str(field))

    redis.hget = hget  # type: ignore[method-assign]
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "background_leader", False)
    rule_expiry._local_expiry.clear()
    for tid, task in list(getattr(sb, "_expiry_rebuild_tasks", {}).items()):
        task.cancel()
        getattr(sb, "_expiry_rebuild_tasks", {}).pop(tid, None)
    yield redis, tmp_path
    for tid, task in list(getattr(sb, "_expiry_rebuild_tasks", {}).items()):
        task.cancel()
        getattr(sb, "_expiry_rebuild_tasks", {}).pop(tid, None)
    rule_expiry._local_expiry.clear()


@pytest.mark.asyncio
async def test_published_snapshot_includes_allow_expires_for_future_timed_allow(env, monkeypatch):
    """Future timed allows stay in the allow set AND carry expires_at for the edge clock."""
    redis, policy_dir = env
    now = datetime(2026, 8, 1, 12, 0, tzinfo=timezone.utc)
    expires = now + timedelta(hours=24)
    monkeypatch.setattr(sb, "utc_now", lambda: now)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: now)
    await rule_expiry.set_rule_expiry(TENANT, "allow", "timed.example", expires)

    out = await sb.build_edge_policy_snapshot(TENANT)
    assert not out.get("skipped"), out
    exact = _exact(policy_dir)
    assert "timed.example" in exact["allow"]
    assert "keep.example" in exact["allow"]
    allow_expires = exact.get("allow_expires") or {}
    assert "timed.example" in allow_expires
    # Unix ms (or ISO) — product must expose a clock the edge can compare.
    raw = allow_expires["timed.example"]
    if isinstance(raw, (int, float)):
        assert int(raw) == int(expires.timestamp() * 1000)
    else:
        parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        assert abs((parsed - expires).total_seconds()) < 2

    # Wasm policy_bundle must carry the same map (filter host clock; no sidecar rebuild).
    wasm_path = Path(policy_dir) / "wasm_plugin_config.json"
    assert wasm_path.is_file(), "wasm_plugin_config.json missing after snapshot build"
    outer = json.loads(wasm_path.read_text(encoding="utf-8"))
    inner = json.loads(outer.get("policy_bundle") or "{}")
    bundle_expires = inner.get("allow_expires") or {}
    assert "timed.example" in bundle_expires
    assert int(bundle_expires["timed.example"]) == int(expires.timestamp() * 1000)


def test_edge_lookup_honours_allow_expires_without_sidecar_rebuild():
    """Pure policy helper: past allow_expires → not allowed (sidecar-down case)."""
    from sidecar.app.edge_policy.allow_expires import is_allow_active

    now_ms = 1_700_000_000_000
    assert is_allow_active("timed.example", {"timed.example": now_ms + 60_000}, now_ms=now_ms) is True
    assert is_allow_active("timed.example", {"timed.example": now_ms - 1}, now_ms=now_ms) is False
    assert is_allow_active("permanent.example", {}, now_ms=now_ms) is True
    # Malformed → fail closed for that entry (parity with Wasm).
    assert is_allow_active("bad.example", {"bad.example": "nope"}, now_ms=now_ms) is False  # type: ignore[arg-type]
