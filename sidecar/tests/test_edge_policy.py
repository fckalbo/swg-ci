"""Edge policy bloom and snapshot builder tests."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy.bloom import BloomFilter
from sidecar.app.edge_policy import snapshot_builder as sb


def _mock_redis_sets(*, allow: set[str], block: set[str], allow_total: int | None = None, block_total: int | None = None) -> MagicMock:
    r = MagicMock()

    async def scard(key: str) -> int:
        if "whitelist" in key:
            return allow_total if allow_total is not None else len(allow)
        return block_total if block_total is not None else len(block)

    async def sscan(key: str, cursor: int = 0, count: int = 1000):
        members = sorted(allow if "whitelist" in key else block)
        if cursor != 0:
            return 0, []
        return 0, list(members)

    async def set_lock(key: str, value: str, ex=None, nx=False):
        if nx and key in getattr(r, "_lock_kv", {}):
            return False
        r._lock_kv = getattr(r, "_lock_kv", {})
        r._lock_kv[key] = value
        return True

    async def delete(key: str):
        getattr(r, "_lock_kv", {}).pop(key, None)

    async def hgetall(key: str):
        # W2-PF21: snapshot build always reads swg:overrides (fail closed on error).
        return {}

    async def incr(key: str) -> int:
        r._kv = getattr(r, "_kv", {})
        r._kv[key] = int(r._kv.get(key, 0)) + 1
        return r._kv[key]

    r.scard = AsyncMock(side_effect=scard)
    r.sscan = AsyncMock(side_effect=sscan)
    r.set = AsyncMock(side_effect=set_lock)
    r.delete = AsyncMock(side_effect=delete)
    r.hgetall = AsyncMock(side_effect=hgetall)
    r.incr = AsyncMock(side_effect=incr)
    # W2-PF28: a Lite build reads the category index (no categories here).
    r.smembers = AsyncMock(return_value=set())
    # Snapshot build reads the licence context (cache epoch via GET) and releases its lock with a
    # Lua compare-and-delete (EVAL).
    r.get = AsyncMock(return_value=None)
    r.eval = AsyncMock(return_value=1)
    return r


def test_bloom_filter_might_contain() -> None:
    """Added domains are likely present; absent domains usually are not."""
    bloom = BloomFilter(size_bits=4096, num_hashes=5)
    bloom.add("allowed.example")
    assert bloom.might_contain("allowed.example") is True
    assert bloom.might_contain("missing.example") is False


@pytest.mark.asyncio
async def test_build_snapshot_writes_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Snapshot builder writes manifest and exact/bloom files."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)

    monkeypatch.setattr(
        database_mod,
        "redis_client",
        _mock_redis_sets(allow={"good.com", "youtube.com"}, block={"bad.com"}),
    )

    manifest = await sb.build_edge_policy_snapshot("global")
    assert manifest["allow_count"] == 2
    assert manifest["block_count"] == 1
    assert manifest["allow_scanned"] == 2
    current = tmp_path / "current.json"
    assert current.is_file()
    loaded = json.loads(current.read_text(encoding="utf-8"))
    assert loaded["version"] == manifest["version"]
    assert (tmp_path / loaded["files"]["exact"]).is_file()
    assert (tmp_path / loaded["files"]["suffix"]).is_file()
    assert loaded["suffix"]["count"] >= 1
    assert sb.swg_edge_snapshot_age_seconds._value.get() >= 0.0


@pytest.mark.asyncio
async def test_build_snapshot_truncates_exact_not_bloom(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Bloom scans full Redis set; exact lists respect snapshot/exact caps."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 2)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 3)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)

    allow = {f"a{i}.com" for i in range(10)}
    monkeypatch.setattr(
        database_mod,
        "redis_client",
        _mock_redis_sets(allow=allow, block=set(), allow_total=10),
    )

    manifest = await sb.build_edge_policy_snapshot("global")
    assert manifest["allow_count"] == 10
    assert manifest["allow_bloom_count"] == 10
    assert manifest["allow_scanned"] == 3
    assert manifest["exact_allow_count"] == 2
    assert manifest["allow_truncated"] is True

    current = json.loads((tmp_path / "current.json").read_text(encoding="utf-8"))
    exact = json.loads((tmp_path / current["files"]["exact"]).read_text(encoding="utf-8"))
    assert len(exact["allow"]) == 2

    expected_bloom = BloomFilter(size_bits=4096, num_hashes=5)
    expected_bloom.add_many(allow)
    actual_bloom_bytes = (tmp_path / current["files"]["allow_bloom"]).read_bytes()
    assert actual_bloom_bytes == expected_bloom.to_bytes()


@pytest.mark.asyncio
async def test_build_snapshot_truncates_large_sets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exact snapshot scans at most EDGE_POLICY_SNAPSHOT_MAX_DOMAINS per set."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 5)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 3)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)

    allow = {f"a{i}.com" for i in range(10)}
    monkeypatch.setattr(
        database_mod,
        "redis_client",
        _mock_redis_sets(allow=allow, block=set(), allow_total=10),
    )

    manifest = await sb.build_edge_policy_snapshot("global")
    assert manifest["allow_count"] == 10
    assert manifest["allow_bloom_count"] == 10
    assert manifest["allow_scanned"] == 3
    assert manifest["allow_truncated"] is True


@pytest.mark.asyncio
async def test_build_snapshot_skipped_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """No-op when EDGE_POLICY_ENABLED is false."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)
    out = await sb.build_edge_policy_snapshot("global")
    assert out.get("skipped") is True


@pytest.mark.asyncio
async def test_build_snapshot_skips_empty_redis_when_previous_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty Redis read must not overwrite a good on-disk snapshot."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)

    monkeypatch.setattr(
        database_mod,
        "redis_client",
        _mock_redis_sets(allow={"good.com"}, block={"bad.com"}),
    )
    manifest = await sb.build_edge_policy_snapshot("global")
    previous_version = manifest["version"]

    monkeypatch.setattr(
        database_mod,
        "redis_client",
        _mock_redis_sets(allow=set(), block=set(), allow_total=0, block_total=0),
    )
    skipped = await sb.build_edge_policy_snapshot("global")
    assert skipped.get("skipped") is True
    assert skipped.get("reason") == "empty_redis_read"
    assert skipped.get("previous_version") == previous_version

    current = json.loads((tmp_path / "current.json").read_text(encoding="utf-8"))
    assert current["version"] == previous_version
