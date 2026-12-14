"""W2-PF21 / N6: an operator override always wins at the edge, not only in the sidecar.

Proof attempt 7: an ``rbi`` override on allow-listed ``example.net`` left Envoy answering
``local=Allow hit=AllowExact`` from snapshots built after the override. The snapshot builder
read only ``swg:whitelist`` / ``swg:blocklist``; it never consulted ``swg:overrides``.

These tests drive the real override Redis write (the same key ``POST /admin/override/set`` uses)
and the real snapshot builder. They assert the published L1 artifacts leave an overridden host
out of allow/block exact and allow bloom, and that Wasm's L1 order (block-bloom before suffix
allow) cannot answer Allow from a covering suffix either.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.bloom import BloomFilter
from sidecar.app.edge_policy.suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_TENANT,
    VERDICT_ALLOW,
    VERDICT_BLOCK,
)
from sidecar.app.edge_policy.suffix_table import SuffixTable
from sidecar.app.policy.cache_invalidation import invalidate_domain_cache_pattern


class OverrideAwareRedis:
    """In-memory Redis for list sets, override hash, locks, generation and version counter."""

    def __init__(self, *, allow=(), block=(), wildcards=(), overrides=None):
        self.sets = {
            "allow": set(allow),
            "block": set(block),
            "wildcards": set(wildcards),
        }
        self.hashes: dict[str, dict[str, str]] = {}
        if overrides:
            self.hashes[get_tenant_key("swg:overrides", tenant_id="global")] = dict(overrides)
        self.kv: dict[str, str] = {}

    def _set_for(self, key: str) -> set:
        if "whitelist" in key:
            return self.sets["allow"]
        if "blocklist" in key:
            return self.sets["block"]
        if "active_wildcard" in key:
            return self.sets["wildcards"]
        return self.sets.setdefault(key, set())

    async def scard(self, key):
        return len(self._set_for(key))

    async def sscan(self, key, cursor=0, count=1000):
        return 0, sorted(self._set_for(key))

    async def smembers(self, key):
        return set(self._set_for(key))

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def hscan(self, key, cursor=0, count=1000, match=None):
        _ = (cursor, count, match)
        return 0, list(self.hashes.get(key, {}).items())

    async def hset(self, key, field=None, value=None, mapping=None):
        h = self.hashes.setdefault(key, {})
        if mapping:
            h.update({str(k): str(v) for k, v in mapping.items()})
            return len(mapping)
        h[str(field)] = str(value)
        return 1

    async def hdel(self, key, *fields):
        h = self.hashes.setdefault(key, {})
        n = 0
        for f in fields:
            if f in h:
                del h[f]
                n += 1
        return n

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return False
        self.kv[key] = str(value)
        return True

    async def get(self, key):
        return self.kv.get(key)

    async def delete(self, *keys):
        n = 0
        for k in keys:
            if k in self.kv or k in self.hashes:
                self.kv.pop(k, None)
                self.hashes.pop(k, None)
                n += 1
        return n

    async def incr(self, key):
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
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    # Keep dedicated CDN suffixes out of these fixtures so suffix cases are explicit.
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", set())
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    redis = OverrideAwareRedis(allow={"example.net", "other.example"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


async def _admin_override_write(redis: OverrideAwareRedis, domain: str, verdict: str) -> None:
    """The Redis half of ``POST /admin/override/set`` (same key, same generation bump)."""
    key = get_tenant_key("swg:overrides", tenant_id="global")
    await redis.hset(key, domain, verdict)
    await invalidate_domain_cache_pattern("global", domain)


async def _admin_override_remove(redis: OverrideAwareRedis, domain: str) -> None:
    """The Redis half of ``POST /admin/override/remove``."""
    key = get_tenant_key("swg:overrides", tenant_id="global")
    await redis.hdel(key, domain)
    await invalidate_domain_cache_pattern("global", domain)


async def _build() -> dict:
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    return out


def _read_exact(policy_dir: Path) -> dict:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    exact = json.loads((policy_dir / current["files"]["exact"]).read_text(encoding="utf-8"))
    return exact


def _bloom_from(policy_dir: Path, which: str) -> BloomFilter:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    raw = (policy_dir / current["files"][which]).read_bytes()
    bloom = BloomFilter(
        size_bits=config_mod.EDGE_POLICY_BLOOM_BITS,
        num_hashes=config_mod.EDGE_POLICY_BLOOM_HASHES,
    )
    bloom._bytes = bytearray(raw)
    return bloom


def _suffix_table(policy_dir: Path) -> SuffixTable:
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    return SuffixTable.from_bytes((policy_dir / current["files"]["suffix"]).read_bytes())


def _override_exact_hosts(policy_dir: Path) -> set[str]:
    """Hosts in the snapshot override set (disk bin, else plugin ``override_exact_b64``)."""
    import base64
    import struct

    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    rel = (current.get("files") or {}).get("override_exact_bin")
    raw: bytes | None = None
    if rel:
        path = policy_dir / rel
        if path.is_file():
            raw = path.read_bytes()
    if raw is None:
        outer_path = policy_dir / "wasm_plugin_config.json"
        if outer_path.is_file():
            outer = json.loads(outer_path.read_text(encoding="utf-8"))
            inner = json.loads(outer.get("policy_bundle") or "{}")
            b64 = inner.get("override_exact_b64") if isinstance(inner, dict) else None
            if b64:
                raw = base64.standard_b64decode(b64)
    if not raw:
        return set()
    magic, fmt, count, _reserved, _pad = struct.unpack_from("<8sHII14s", raw, 0)
    if magic != b"SWGEXCT1" or fmt != 1:
        return set()
    index_off = 32
    entry_size = 8
    payload_off = index_off + count * entry_size
    hosts: set[str] = set()
    for i in range(count):
        offset, length, _a, _b, _c = struct.unpack_from("<IBBBB", raw, index_off + i * entry_size)
        start = payload_off + offset
        hosts.add(raw[start : start + length].decode("ascii"))
    return hosts


def _wasm_l1_verdict(policy_dir: Path, host: str) -> str:
    """Mirror ``PolicySnapshot::lookup_l1`` in the Wasm filter (no Wasm rebuild required)."""
    host = host.strip().lower().strip(".")
    # W2-PF23: override set first (Miss → sidecar), including under a covering suffix BLOCK.
    if host in _override_exact_hosts(policy_dir):
        return "Miss"
    exact = _read_exact(policy_dir)
    allow_exact = set(exact.get("allow") or [])
    block_exact = set(exact.get("block") or [])
    allow_bloom = _bloom_from(policy_dir, "allow_bloom")
    block_bloom = _bloom_from(policy_dir, "block_bloom")
    suffix = _suffix_table(policy_dir).lookup(host)

    if suffix is not None and suffix.verdict == VERDICT_BLOCK:
        return "Block"
    if host in block_exact:
        return "Block"
    if block_bloom.might_contain(host):
        # Bloom FP / override-deferral: edge Misses so the sidecar decides.
        return "Miss"
    if (
        suffix is not None
        and suffix.verdict == VERDICT_ALLOW
        and suffix.cdn_class in (CDN_CLASS_DEDICATED, CDN_CLASS_TENANT)
    ):
        return "Allow"
    if host in allow_exact:
        return "Allow"
    if allow_bloom.might_contain(host):
        return "Allow"
    return "Miss"


def _assert_host_deferred(policy_dir: Path, host: str) -> None:
    exact = _read_exact(policy_dir)
    assert host not in (exact.get("allow") or []), exact
    assert host not in (exact.get("block") or []), exact
    assert _bloom_from(policy_dir, "allow_bloom").might_contain(host) is False
    assert _wasm_l1_verdict(policy_dir, host) == "Miss"


@pytest.mark.asyncio
async def test_rbi_override_on_allow_listed_host_is_deferred_at_edge(env) -> None:
    redis, policy_dir = env
    await _build()
    assert _wasm_l1_verdict(policy_dir, "example.net") == "Allow"

    await _admin_override_write(redis, "example.net", "rbi")
    out = await _build()
    assert not out.get("skipped"), out
    _assert_host_deferred(policy_dir, "example.net")
    # Neighbour on the allow list is untouched.
    assert _wasm_l1_verdict(policy_dir, "other.example") == "Allow"


@pytest.mark.asyncio
async def test_block_override_on_allow_listed_host_is_deferred_at_edge(env) -> None:
    redis, policy_dir = env
    await _build()
    await _admin_override_write(redis, "example.net", "block")
    await _build()
    _assert_host_deferred(policy_dir, "example.net")


@pytest.mark.asyncio
async def test_allow_override_on_block_listed_host_is_deferred_at_edge(env) -> None:
    redis, policy_dir = env
    redis.sets["allow"].clear()
    redis.sets["block"].add("blocked.example")
    await _build()
    assert _wasm_l1_verdict(policy_dir, "blocked.example") == "Block"

    await _admin_override_write(redis, "blocked.example", "allow")
    await _build()
    _assert_host_deferred(policy_dir, "blocked.example")


@pytest.mark.asyncio
async def test_override_on_suffix_only_host_is_deferred_at_edge(env) -> None:
    """A tenant ``*.acmecorp.com`` allow must not L1-allow an overridden child."""
    redis, policy_dir = env
    # Keep one allow-list member so the empty-Redis guard does not skip rebuilds;
    # the host under test is covered only by the tenant suffix, not by that list.
    redis.sets["allow"] = {"unrelated.example"}
    redis.sets["wildcards"].add("acmecorp.com")
    await _build()
    assert _suffix_table(policy_dir).lookup("a.acmecorp.com") is not None
    assert _wasm_l1_verdict(policy_dir, "a.acmecorp.com") == "Allow"

    await _admin_override_write(redis, "a.acmecorp.com", "rbi")
    await _build()
    # Suffix rule may still exist for siblings; this host must Miss before suffix allow.
    assert _wasm_l1_verdict(policy_dir, "a.acmecorp.com") == "Miss"
    assert _wasm_l1_verdict(policy_dir, "b.acmecorp.com") == "Allow"


@pytest.mark.asyncio
async def test_override_removed_list_answers_again(env) -> None:
    redis, policy_dir = env
    await _build()
    await _admin_override_write(redis, "example.net", "rbi")
    await _build()
    _assert_host_deferred(policy_dir, "example.net")

    await _admin_override_remove(redis, "example.net")
    await _build()
    assert _wasm_l1_verdict(policy_dir, "example.net") == "Allow"


@pytest.mark.asyncio
async def test_each_override_change_bumps_snapshot_version(env) -> None:
    """Override set/remove bumps policy generation; the new snapshot version ends L2 keys
    ``swg:verdict:<host>:...:v<N>`` for the previous version (Wasm keys include the version)."""
    redis, policy_dir = env
    v0 = (await _build())["version"]
    await _admin_override_write(redis, "example.net", "rbi")
    v1 = (await _build())["version"]
    await _admin_override_write(redis, "example.net", "block")
    v2 = (await _build())["version"]
    await _admin_override_remove(redis, "example.net")
    v3 = (await _build())["version"]
    assert v0 < v1 < v2 < v3, (v0, v1, v2, v3)
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["version"] == v3
