"""W2-PF23 / N11: an override must win over a suffix allow at the edge (proof attempt 8).

Attempt 8: ``fonts.gstatic.com`` (covered only by the shipped dedicated suffix ``gstatic.com``)
with an ``rbi`` override still got Envoy ``hit=SuffixAllow`` on snapshots built after the
override. Allow-listed hosts Missed (removed from allow_exact); overridden hosts never
read ``hit=BlockBloom``.

Root cause under test: Python ``bloom.py`` inserts with unlimited-int indexes while Rust
``policy_snapshot.rs`` looks up with wrapping ``u64``. At production
``EDGE_POLICY_BLOOM_BITS=15_000_000`` they disagree (``2^64 % bits != 0``). PF21 tests used
4096 bits (a power of two), which masks the mismatch.

These tests build with the real snapshot builder at production bloom bits, then look up with
a byte-exact reimplementation of the Rust bloom + ``lookup_l1`` order. An overridden host
under a dedicated suffix allow must Miss (defer to the sidecar).
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_TENANT,
    VERDICT_ALLOW,
    VERDICT_BLOCK,
    SuffixRule,
    compile_exact_domains,
)
from sidecar.app.edge_policy.suffix_table import SuffixTable
from sidecar.tests.test_pf21_override_edge_snapshot import (
    OverrideAwareRedis,
    _admin_override_remove,
    _admin_override_write,
    _build,
    _read_exact,
)


def _u64_wrapping_bit_indexes(value: str, *, size_bits: int, num_hashes: int) -> list[int]:
    """Match ``my-wasm-filter/src/policy_snapshot.rs`` ``bit_indexes`` / ``might_contain``."""
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    h1 = struct.unpack("<Q", digest[:8])[0]
    h2 = struct.unpack("<Q", digest[8:16])[0]
    out: list[int] = []
    for i in range(num_hashes):
        mul = (i * h2) & 0xFFFFFFFFFFFFFFFF
        combined = (h1 + mul) & 0xFFFFFFFFFFFFFFFF
        out.append(combined % size_bits)
    return out


class _RustBloom:
    """Bloom filter that looks up with Rust wrapping indexes over Python-built bytes."""

    def __init__(self, raw: bytes, *, size_bits: int, num_hashes: int) -> None:
        expected = (size_bits + 7) // 8
        assert len(raw) >= expected, (len(raw), expected)
        self.size_bits = size_bits
        self.num_hashes = num_hashes
        self._bytes = raw[:expected]

    def might_contain(self, value: str) -> bool:
        if not value:
            return False
        for idx in _u64_wrapping_bit_indexes(
            value, size_bits=self.size_bits, num_hashes=self.num_hashes
        ):
            byte_i, bit_i = divmod(idx, 8)
            if not (self._bytes[byte_i] & (1 << bit_i)):
                return False
        return True


def _plugin_inner(policy_dir: Path) -> dict:
    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    inner = json.loads(outer["policy_bundle"])
    assert isinstance(inner, dict)
    return inner


def _exact_hosts_from_b64(b64: str | None) -> set[str]:
    if not b64:
        return set()
    raw = base64.standard_b64decode(b64)
    # swg-exact-v1: header 32 bytes, then index entries, then payload of ASCII names.
    magic, fmt, count, _reserved, _pad = struct.unpack_from("<8sHII14s", raw, 0)
    assert magic == b"SWGEXCT1", magic
    assert fmt == 1
    index_off = 32
    entry_size = 8
    payload_off = index_off + count * entry_size
    hosts: set[str] = set()
    for i in range(count):
        offset, length, _a, _b, _c = struct.unpack_from("<IBBBB", raw, index_off + i * entry_size)
        start = payload_off + offset
        hosts.add(raw[start : start + length].decode("ascii"))
    return hosts


def rust_lookup_l1(policy_dir: Path, host: str) -> tuple[str, str]:
    """Byte-exact reimplementation of ``PolicySnapshot::lookup_l1`` (plugin bundle path).

    Returns ``(verdict, hit_kind)`` with the same names the Wasm filter logs.
    """
    domain = host.strip().lower().strip(".")
    inner = _plugin_inner(policy_dir)
    bits = int(inner.get("bloom_bits") or config_mod.EDGE_POLICY_BLOOM_BITS)
    hashes = int(inner.get("bloom_hashes") or config_mod.EDGE_POLICY_BLOOM_HASHES)

    override_hosts = _exact_hosts_from_b64(inner.get("override_exact_b64"))
    # Also accept a plain list form if a future builder emits it.
    for item in inner.get("override_exact") or []:
        if isinstance(item, str) and item.strip():
            override_hosts.add(item.strip().lower())

    allow_exact = _exact_hosts_from_b64(inner.get("allow_exact_b64"))
    block_exact = _exact_hosts_from_b64(inner.get("block_exact_b64"))
    allow_bloom = None
    block_bloom = None
    if inner.get("allow_bloom_b64"):
        allow_bloom = _RustBloom(
            base64.standard_b64decode(inner["allow_bloom_b64"]),
            size_bits=bits,
            num_hashes=hashes,
        )
    if inner.get("block_bloom_b64"):
        block_bloom = _RustBloom(
            base64.standard_b64decode(inner["block_bloom_b64"]),
            size_bits=bits,
            num_hashes=hashes,
        )
    suffix = None
    if inner.get("suffix_b64"):
        suffix = SuffixTable.from_bytes(base64.standard_b64decode(inner["suffix_b64"])).lookup(
            domain
        )

    # Order must match policy_snapshot.rs::lookup_l1 (override set first when present).
    if domain in override_hosts:
        return "Miss", "Override"
    if suffix is not None and suffix.verdict == VERDICT_BLOCK:
        return "Block", "SuffixBlock"
    if domain in block_exact:
        return "Block", "BlockExact"
    if block_bloom is not None and block_bloom.might_contain(domain):
        return "Miss", "BlockBloom"
    if (
        suffix is not None
        and suffix.verdict == VERDICT_ALLOW
        and suffix.cdn_class in (CDN_CLASS_DEDICATED, CDN_CLASS_TENANT)
    ):
        return "Allow", "SuffixAllow"
    if domain in allow_exact:
        return "Allow", "AllowExact"
    if allow_bloom is not None and allow_bloom.might_contain(domain):
        return "Allow", "AllowBloom"
    return "Miss", "Miss"


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Production bloom bits — the size that exposes the Python/Rust index mismatch."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 15_000_000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 7)
    # Ship the real dedicated CDN set that covers fonts.gstatic.com.
    monkeypatch.setattr(
        config_mod,
        "CDN_DEDICATED_SUFFIXES",
        {"gstatic.com", "googlevideo.com"},
    )
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", set())
    redis = OverrideAwareRedis(
        allow={"allowed.example", "other.example"},
        block={"blocked.example", "catblock.example"},
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


def test_production_bloom_bits_match_rust_wrapping() -> None:
    """Pin the N11 cause and the fix: builder indexes must match Rust wrapping u64.

    The pre-fix Python formula used unlimited ints and disagreed at 15M bits; the
    builder now wraps like ``policy_snapshot.rs``. The unlimited-int formula is kept
    inline here so the mismatch that shipped in attempt 8 stays documented.
    """
    from sidecar.app.edge_policy.bloom import _bit_indexes

    host = "fonts.gstatic.com"
    bits, hashes = 15_000_000, 7
    digest = hashlib.sha256(host.encode("utf-8")).digest()
    h1 = struct.unpack("<Q", digest[:8])[0]
    h2 = struct.unpack("<Q", digest[8:16])[0]
    unlimited = [(h1 + i * h2) % bits for i in range(hashes)]
    rust = _u64_wrapping_bit_indexes(host, size_bits=bits, num_hashes=hashes)
    assert unlimited != rust  # historical bug (attempt 8)
    assert _bit_indexes(host, size_bits=bits, num_hashes=hashes) == rust


@pytest.mark.asyncio
async def test_n11_rbi_override_on_suffix_only_host_misses_at_edge(env) -> None:
    """(a) Host covered only by a dedicated suffix allow + rbi override → edge Miss."""
    redis, policy_dir = env
    await _build()
    verdict, kind = rust_lookup_l1(policy_dir, "fonts.gstatic.com")
    assert (verdict, kind) == ("Allow", "SuffixAllow")

    await _admin_override_write(redis, "fonts.gstatic.com", "rbi")
    await _build()
    verdict, kind = rust_lookup_l1(policy_dir, "fonts.gstatic.com")
    assert verdict == "Miss", (verdict, kind)
    assert kind in {"Override", "BlockBloom"}, (verdict, kind)
    # Sibling under the same suffix still allowed.
    assert rust_lookup_l1(policy_dir, "ssl.gstatic.com")[0] == "Allow"


@pytest.mark.asyncio
async def test_n11_override_on_exact_allow_listed_host_misses(env) -> None:
    """(b) Exact allow-listed host + override → Miss (not AllowExact)."""
    redis, policy_dir = env
    await _build()
    assert rust_lookup_l1(policy_dir, "allowed.example")[0] == "Allow"

    await _admin_override_write(redis, "allowed.example", "block")
    await _build()
    assert rust_lookup_l1(policy_dir, "allowed.example")[0] == "Miss"
    assert "allowed.example" not in (_read_exact(policy_dir).get("allow") or [])


@pytest.mark.asyncio
async def test_n11_override_on_category_block_host_misses(env, monkeypatch) -> None:
    """(c) Host in a category block + allow override → Miss (not BlockExact)."""
    redis, policy_dir = env

    async def _fake_categories(tenant_id: str):
        return ["catblock.example"], {"categories": 1}

    monkeypatch.setattr(
        "sidecar.app.categories.service.load_all_category_block_domains",
        _fake_categories,
    )
    from sidecar.app.licensing.schema import Feature

    class _Lic:
        def has_feature(self, feature):
            return feature == Feature.CATEGORY_BLOCKING

        class status:
            value = "active"

    async def _lic():
        return _Lic()

    monkeypatch.setattr(sb, "get_license_context", _lic)
    redis.sets["block"].discard("catblock.example")
    await _build()
    assert rust_lookup_l1(policy_dir, "catblock.example")[0] == "Block"

    await _admin_override_write(redis, "catblock.example", "allow")
    await _build()
    assert rust_lookup_l1(policy_dir, "catblock.example")[0] == "Miss"


@pytest.mark.asyncio
async def test_n11_allow_override_under_suffix_block_misses(env, monkeypatch) -> None:
    """(d) Suffix BLOCK + allow override → Miss (F-315). Requires override-first in Wasm."""
    redis, policy_dir = env

    def _rules_with_block(tenant_bases: set[str]):
        from sidecar.app.edge_policy.suffix_rules import static_suffix_rules

        return static_suffix_rules(tenant_bases) + [
            SuffixRule("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
        ]

    monkeypatch.setattr(sb, "static_suffix_rules", _rules_with_block)
    await _build()
    assert rust_lookup_l1(policy_dir, "safe.evil.com") == ("Block", "SuffixBlock")

    await _admin_override_write(redis, "safe.evil.com", "allow")
    await _build()
    verdict, kind = rust_lookup_l1(policy_dir, "safe.evil.com")
    assert (verdict, kind) == ("Miss", "Override")
    assert rust_lookup_l1(policy_dir, "other.evil.com")[0] == "Block"


@pytest.mark.asyncio
async def test_n11_override_removed_suffix_allow_returns(env) -> None:
    redis, policy_dir = env
    await _admin_override_write(redis, "fonts.gstatic.com", "rbi")
    await _build()
    assert rust_lookup_l1(policy_dir, "fonts.gstatic.com")[0] == "Miss"

    await _admin_override_remove(redis, "fonts.gstatic.com")
    await _build()
    assert rust_lookup_l1(policy_dir, "fonts.gstatic.com") == ("Allow", "SuffixAllow")


def test_compile_exact_roundtrip_helper() -> None:
    """Sanity: our exact-set decoder matches the compiler (used by rust_lookup_l1)."""
    blob, meta = compile_exact_domains(["Z.example", "a.example", "a.example"])
    assert meta["count"] == 2
    hosts = _exact_hosts_from_b64(base64.standard_b64encode(blob).decode("ascii"))
    assert hosts == {"a.example", "z.example"}
