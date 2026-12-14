"""Suffix compiler, binary format, and L2 lookup tests."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy import suffix_table
from sidecar.app.edge_policy.suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_TENANT,
    SuffixRule,
    VERDICT_ALLOW,
    VERDICT_BLOCK,
    compile_exact_domains,
    compile_l1_wasm_payload,
    compile_suffix_rules,
    is_valid_suffix_rule,
    merge_suffix_rules,
)
from sidecar.app.edge_policy.suffix_table import SuffixTable
from sidecar.app.edge_policy.wasm_bundle import (
    build_wasm_plugin_config_from_l1_payload,
    build_wasm_plugin_config_payload,
)
from sidecar.tests.test_edge_policy import _mock_redis_sets


def test_wasm_plugin_config_payload_embeds_suffix_b64() -> None:
    blob, _ = compile_suffix_rules(
        [SuffixRule("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]
    )
    outer = build_wasm_plugin_config_payload(version=99, suffix_bytes=blob, shadow=False, enforce=True)
    assert outer["enforce"] is True
    assert outer["shadow"] is False
    assert outer["fail_open"] is False
    inner = json.loads(outer["policy_bundle"])
    assert inner["version"] == 99
    assert inner["suffix_b64"]
    assert "googlevideo" in inner["suffix_b64"] or len(inner["suffix_b64"]) > 8


def test_compile_exact_domains_sorted_binary() -> None:
    body, meta = compile_exact_domains(["z.example", "a.example", "a.example"])
    assert meta["count"] == 2
    assert body[:8] == b"SWGEXCT1"


def test_l1_wasm_payload_embeds_exact_and_bloom_b64() -> None:
    payload = compile_l1_wasm_payload(
        suffix_rules=[SuffixRule("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)],
        allow_exact_domains=["good.example"],
        block_exact_domains=["bad.example"],
        allow_bloom_domains=["bloom-good.example"],
        block_bloom_domains=["bloom-bad.example"],
        bloom_bits=4096,
        bloom_hashes=5,
    )
    outer = build_wasm_plugin_config_from_l1_payload(payload, version=100, enforce=True)
    inner = json.loads(outer["policy_bundle"])
    assert inner["allow_exact_b64"]
    assert inner["block_exact_b64"]
    assert inner["allow_bloom_b64"]
    assert inner["block_bloom_b64"]
    assert inner["bloom_bits"] == 4096
    assert inner["bloom_hashes"] == 5


def test_psl_rejects_public_suffix_only() -> None:
    assert is_valid_suffix_rule("com") is False
    assert is_valid_suffix_rule("co.uk") is False
    assert is_valid_suffix_rule("googlevideo.com") is True


def test_suffix_lookup_googlevideo_shard() -> None:
    rules = [SuffixRule("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]
    blob, _meta = compile_suffix_rules(rules)
    table = SuffixTable.from_bytes(blob)
    host = "rr6---sn-ux37e7ld.googlevideo.com"
    match = table.lookup(host)
    assert match is not None
    assert match.verdict == VERDICT_ALLOW
    assert match.cdn_class == CDN_CLASS_DEDICATED


def test_suffix_does_not_match_embedded_label() -> None:
    rules = [SuffixRule("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]
    blob, _ = compile_suffix_rules(rules)
    table = SuffixTable.from_bytes(blob)
    assert table.lookup("evilgooglevideo.com") is None


def test_tenant_suffix_authorizes() -> None:
    rules = [SuffixRule("acmecorp.com", VERDICT_ALLOW, CDN_CLASS_TENANT)]
    blob, _ = compile_suffix_rules(rules)
    table = SuffixTable.from_bytes(blob)
    match = table.lookup("cdn.acmecorp.com")
    assert match is not None
    assert match.cdn_class == CDN_CLASS_TENANT


def test_non_registrable_suffix_rejected() -> None:
    """PSL guard: '.corp' is not a public TLD, so 'acme.corp' is not a registrable domain — dropped."""
    blob, _ = compile_suffix_rules([SuffixRule("acme.corp", VERDICT_ALLOW, CDN_CLASS_TENANT)])
    assert SuffixTable.from_bytes(blob).lookup("cdn.acme.corp") is None


def test_merge_block_beats_allow() -> None:
    merged = merge_suffix_rules(
        [
            SuffixRule("evil.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED),
            SuffixRule("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
        ]
    )
    assert len(merged) == 1
    assert merged[0].verdict == 1  # VERDICT_BLOCK


@pytest.mark.asyncio
async def test_snapshot_writes_suffix_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)

    r = _mock_redis_sets(allow={"good.com"}, block=set())

    async def smembers(key: str):
        if "active_wildcard_bases" in key:
            return {"acme.example"}
        return set()

    r.smembers = AsyncMock(side_effect=smembers)
    monkeypatch.setattr(database_mod, "redis_client", r)

    manifest = await sb.build_edge_policy_snapshot("global")
    current = json.loads((tmp_path / "current.json").read_text(encoding="utf-8"))
    suffix_path = tmp_path / current["files"]["suffix"]
    assert suffix_path.is_file()
    assert manifest["suffix"]["count"] >= 1
    assert manifest["suffix"]["allow_dedicated"] >= 1

    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    assert suffix_table.reload_from_disk() is True
    assert suffix_table.lookup_allow("rr1---sn-test.googlevideo.com") is True
