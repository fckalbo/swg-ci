"""F-106 (W2-B1 fix round 2): the edge-policy version only ever increases, per tenant.

The Wasm filter keys its cached verdicts on the edge-policy version. A version derived from the policy content
comes back when a change is undone (block, then unblock: ABA), and a block cached under it is served again until
its TTL. Every published change must get a new, higher version; an unchanged policy keeps its version (the content
hash still decides "unchanged"). A lost or restored counter must never bring an earlier version back.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy import snapshot_builder as sb


class FakeRedis:
    """In-memory Redis for the snapshot builder: list sets, the build lock, the licence GET, the version counter."""

    def __init__(self, *, allow=(), block=()):
        self.sets = {"allow": set(allow), "block": set(block)}
        self.kv: dict[str, str] = {}
        self.fail_incr = False

    def _set_for(self, key: str) -> set:
        return self.sets["allow" if "whitelist" in key else "block"]

    async def scard(self, key):
        return len(self._set_for(key))

    async def sscan(self, key, cursor=0, count=1000):
        return 0, sorted(self._set_for(key))

    async def smembers(self, key):
        # W2-PF28: a Lite build reads the category index (no categories here).
        return set()

    async def hgetall(self, key):
        # W2-PF21: snapshot build always reads swg:overrides (empty = no overrides).
        return {}

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return False
        self.kv[key] = str(value)
        return True

    async def get(self, key):
        return self.kv.get(key)

    async def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)

    async def incr(self, key):
        if self.fail_incr:
            raise ConnectionError("redis down")
        self.kv[key] = str(int(self.kv.get(key, "0")) + 1)
        return int(self.kv[key])

    async def eval(self, script, numkeys, *args):
        keys, argv = args[:numkeys], args[numkeys:]
        script_str = script if isinstance(script, str) else str(script)
        key = keys[0]
        # Distinguish compare-and-expire (renew) from compare-and-delete (release)
        # and compare-only (hold / fence). Also pending-min and covered-max.
        if "local now = tonumber(ARGV[1])" in script_str and "tonumber(cur) > now" in script_str:
            now = float(argv[0])
            cur = self.kv.get(key)
            if cur is None or float(cur) > now:
                self.kv[key] = str(argv[0])
                return 1
            return 0
        if "local n = tonumber(ARGV[1])" in script_str and "tonumber(cur) < n" in script_str:
            n = int(float(argv[0]))
            cur = self.kv.get(key)
            if cur is None or int(float(cur)) < n:
                self.kv[key] = str(n)
                return n
            return int(float(cur))
        if "redis.call('get', KEYS[1]) == ARGV[1]" in script_str and "expire" in script_str:
            if self.kv.get(key) == argv[0]:
                return 1
            return 0
        if "redis.call('get', KEYS[1]) == ARGV[1]" in script_str and "del" in script_str:
            if self.kv.get(key) == argv[0]:
                self.kv.pop(key, None)
                return 1
            return 0
        if "redis.call('get', KEYS[1]) == ARGV[1]" in script_str:
            return 1 if self.kv.get(key) == argv[0] else 0
        raise AssertionError(f"unexpected script: {script_str[:60]}")


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    redis = FakeRedis(allow={"good.test"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


async def _build(tid: str = "global") -> dict:
    out = await sb.build_edge_policy_snapshot(tid)
    assert not out.get("skipped"), out
    return out


def _published_version(policy_dir: Path) -> int:
    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    return int(json.loads(outer["policy_bundle"])["version"])


@pytest.mark.asyncio
async def test_block_then_unblock_gets_a_new_higher_version(env) -> None:
    """The ABA of F-106: the content returns to what it was, the version must not."""
    redis, policy_dir = env
    v0 = (await _build())["version"]
    redis.sets["block"].add("example.test")
    v1 = (await _build())["version"]
    redis.sets["block"].discard("example.test")
    unblocked = await _build()
    v2 = unblocked["version"]
    assert v0 < v1 < v2, (v0, v1, v2)
    assert _published_version(policy_dir) == v2, "the filter's bundle carries the new version"
    assert json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))["version"] == v2


@pytest.mark.asyncio
async def test_an_unchanged_policy_keeps_its_version(env) -> None:
    redis, policy_dir = env
    v0 = (await _build())["version"]
    again = await sb.build_edge_policy_snapshot("global")
    assert (again.get("skipped"), again.get("reason"), again.get("version")) == (True, "content_unchanged", v0)
    assert _published_version(policy_dir) == v0


@pytest.mark.asyncio
async def test_a_lost_counter_never_brings_an_earlier_version_back(env) -> None:
    """Redis restarted without its data: the counter is gone, the version on disk is the floor."""
    redis, _ = env
    redis.sets["block"].add("a.test")
    v1 = (await _build())["version"]
    redis.kv.pop("swg:edge_policy:version:global")
    redis.sets["block"].add("b.test")
    v2 = (await _build())["version"]
    assert v2 > v1, (v1, v2)
    assert int(redis.kv["swg:edge_policy:version:global"]) == v2, "the counter is raised to the version used"


@pytest.mark.asyncio
async def test_a_counter_restored_ahead_jumps_up(env) -> None:
    """A restore (or a counter from another box) far ahead: the version jumps; the filter takes any new one."""
    redis, policy_dir = env
    v1 = (await _build())["version"]
    redis.kv["swg:edge_policy:version:global"] = str(v1 + 1_000_000)
    redis.sets["block"].add("c.test")
    v2 = (await _build())["version"]
    assert v2 == v1 + 1_000_001
    assert _published_version(policy_dir) == v2


@pytest.mark.asyncio
async def test_an_unreadable_counter_still_gives_a_higher_version(env, caplog) -> None:
    redis, _ = env
    v1 = (await _build())["version"]
    redis.fail_incr = True
    redis.sets["block"].add("d.test")
    with caplog.at_level(logging.WARNING):
        v2 = (await _build())["version"]
    assert v2 == v1 + 1
    assert any("edge policy version counter" in m for m in caplog.messages), caplog.messages


@pytest.mark.asyncio
async def test_the_counter_is_per_tenant(env) -> None:
    redis, _ = env
    await _build("global")
    await _build("t-acme")
    assert {"swg:edge_policy:version:global", "swg:edge_policy:version:t-acme"} <= set(redis.kv)


@pytest.mark.asyncio
async def test_an_unchanged_tenant_policy_keeps_its_version(env) -> None:
    """A tenant is compared with its own snapshot, not the global one, and the global snapshot is left alone."""
    redis, policy_dir = env
    g = (await _build("global"))["version"]
    t = (await _build("t-acme"))["version"]
    again = await sb.build_edge_policy_snapshot("t-acme")
    assert (again.get("skipped"), again.get("reason"), again.get("version")) == (True, "content_unchanged", t)
    tenant_dir = policy_dir / "tenants" / "t-acme"
    assert json.loads((tenant_dir / "current.json").read_text(encoding="utf-8"))["version"] == t
    assert json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))["version"] == g
