"""W2-PF21 round 2: a failed override read must fail closed (do not publish).

Rule 9 / N6: if ``swg:overrides`` cannot be read, the snapshot build must not
publish a version that re-admits overridden hosts into allow/block answers. The
previous snapshot (with exclusions) stays live — same pattern as ``empty_redis_read``.
Visibility: skipped reason on the rebuild result; ``built_at`` is not heartbeated so
``swg_edge_snapshot_age_seconds`` keeps aging into ``EdgePolicySnapshotStale``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.tests.test_pf21_override_edge_snapshot import (
    OverrideAwareRedis,
    _admin_override_write,
    _assert_host_deferred,
    _build,
    _wasm_l1_verdict,
)


class FlakyOverrideRedis(OverrideAwareRedis):
    """Allow-list Redis that can raise on the overrides hash read."""

    def __init__(self, *args, fail_overrides: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self.fail_overrides = fail_overrides

    async def hgetall(self, key):
        if self.fail_overrides and "overrides" in key:
            raise ConnectionError("redis overrides hash unreachable")
        return await super().hgetall(key)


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
    redis = FlakyOverrideRedis(allow={"example.net", "other.example"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


@pytest.mark.asyncio
async def test_override_read_failure_does_not_publish_over_live_snapshot(env, caplog) -> None:
    redis, policy_dir = env
    await _build()
    await _admin_override_write(redis, "example.net", "rbi")
    good = await _build()
    assert not good.get("skipped"), good
    _assert_host_deferred(policy_dir, "example.net")
    previous_version = good["version"]
    previous_built_at = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))[
        "built_at"
    ]

    redis.fail_overrides = True
    with caplog.at_level("ERROR"):
        skipped = await sb.build_edge_policy_snapshot("global")

    assert skipped.get("skipped") is True
    assert skipped.get("reason") == "overrides_unreadable"
    assert skipped.get("previous_version") == previous_version

    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["version"] == previous_version
    assert current["built_at"] == previous_built_at
    # Live snapshot still defers the overridden host (lists did not win again).
    _assert_host_deferred(policy_dir, "example.net")
    assert "overrides" in caplog.text.lower() or "unreadable" in caplog.text.lower()


@pytest.mark.asyncio
async def test_override_read_failure_without_previous_snapshot_still_skips(env) -> None:
    """No on-disk snapshot yet: still must not publish a lists-only snapshot."""
    redis, policy_dir = env
    redis.fail_overrides = True
    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True
    assert out.get("reason") == "overrides_unreadable"
    assert not (policy_dir / "current.json").is_file()
