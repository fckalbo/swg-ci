"""Tests for compact Wasm YAML embedding."""

from __future__ import annotations

import json

from sidecar.app.wasm_yaml_compact import (
    compact_policy_bundle_inner,
    compact_wasm_payload_for_envoy_yaml,
    merge_repo_wasm_extras,
)


def test_compact_policy_bundle_inner_strips_heavy_blobs() -> None:
    inner = {
        "version": 1782901511,
        "suffix_b64": "U1dHU1VGMQAB",
        "allow_exact_b64": "A" * 1000,
        "block_bloom_b64": "B" * 2000,
        "bloom_bits": 15000000,
        "bloom_hashes": 7,
    }
    compact = compact_policy_bundle_inner(inner)
    assert compact == {
        "version": 1782901511,
        "suffix_b64": "U1dHU1VGMQAB",
        "allow_exact_b64": "A" * 1000,
        "block_bloom_b64": "B" * 2000,
        "bloom_bits": 15000000,
        "bloom_hashes": 7,
    }


def test_compact_policy_bundle_inner_drops_oversized_exacts() -> None:
    inner = {
        "version": 2,
        "suffix_b64": "abc",
        "allow_exact_b64": "X" * 2_000_000,
        "bloom_bits": 15000000,
    }
    compact = compact_policy_bundle_inner(inner)
    assert "allow_exact_b64" not in compact


def test_compact_wasm_payload_for_envoy_yaml() -> None:
    inner = {
        "version": 1,
        "suffix_b64": "abc",
        "block_exact_b64": "x" * 500,
        "block_bloom_b64": "y" * 100,
        "bloom_bits": 15000000,
    }
    outer = {
        "policy_dir": "/etc/envoy/policy",
        "enforce": True,
        "policy_bundle": json.dumps(inner),
        "classify_jwt": "tok",
    }
    compact = compact_wasm_payload_for_envoy_yaml(outer)
    parsed_inner = json.loads(compact["policy_bundle"])
    assert parsed_inner.get("block_exact_b64") == "x" * 500
    assert parsed_inner.get("block_bloom_b64")
    assert parsed_inner.get("bloom_bits") == 15000000
    assert compact["classify_jwt"] == "tok"
    assert len(json.dumps(compact)) < 1200


def test_merge_repo_wasm_extras_does_not_copy_classify_jwt() -> None:
    new = {"policy_dir": "/etc/envoy/policy", "enforce": True}
    old = {"classify_jwt": "keep-me", "upload_body_tap": False}
    merged = merge_repo_wasm_extras(new, old)
    assert "classify_jwt" not in merged
    assert merged["upload_body_tap"] is False
