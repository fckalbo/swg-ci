"""Compact Wasm plugin JSON for Envoy listeners.yaml (suffix + blooms + small exacts)."""

from __future__ import annotations

import json
from typing import Any

# Inline suffix + sized blooms + lab-scale exact sets for Wasm L1.
# Full production exact sets (multi-MB) stay disk-only or HTTP-fetched via on_tick.
# Block blooms use verify-on-hit in lib.rs (BlockBloom -> sidecar confirm).
_COMPACT_INNER_KEYS = frozenset({
    "version",
    "suffix_b64",
    "allow_bloom_b64",
    "block_bloom_b64",
    "bloom_bits",
    "bloom_hashes",
    # W11 s07a: the end times go with the tables that carry them (tenant bases in the suffix table, timed exact and
    # bloom allows); without them a timed allow in a stack-up snapshot holds until the first /edge-policy/bundle answer.
    "suffix_allow_expires",
    "allow_expires",
})

# Max b64 length per exact blob embedded in listeners.yaml (~1.1 MB decoded).
_MAX_INLINE_EXACT_B64_LEN = 1_500_000

# classify_jwt is minted at runtime only — never preserved into the git-tracked copy.
_REPO_PRESERVE_KEYS = (
    "upload_body_tap",
    "upload_verify_kill",
    "upload_tap_one_in_n",
    "dlp_tap_redis_stream",
    "verdict_cache_ttl_ms",
    "saas_rbi_hosts",
)


def _maybe_inline_exact(inner: dict[str, Any], out: dict[str, Any]) -> None:
    """Include allow/block exact b64 when small enough for Envoy YAML."""
    for key in ("allow_exact_b64", "block_exact_b64"):
        val = inner.get(key)
        if isinstance(val, str) and val and len(val) <= _MAX_INLINE_EXACT_B64_LEN:
            out[key] = val


def compact_policy_bundle_inner(inner: dict[str, Any]) -> dict[str, Any]:
    """Drop heavy L1 blobs from the inner ``policy_bundle`` object."""
    # In the bundle's own key order (W11 s07a round 2): walking the set made the bytes move with the hash seed and
    # with the number of keys in it.
    compact = {k: v for k, v in inner.items() if k in _COMPACT_INNER_KEYS}
    _maybe_inline_exact(inner, compact)
    return compact


def compact_wasm_payload_for_envoy_yaml(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy safe to embed in listeners.yaml / static envoy YAML."""
    out = dict(payload)
    raw = out.get("policy_bundle")
    if isinstance(raw, str) and raw.strip():
        try:
            inner = json.loads(raw)
            if isinstance(inner, dict):
                out["policy_bundle"] = json.dumps(
                    compact_policy_bundle_inner(inner),
                    separators=(",", ":"),
                )
        except json.JSONDecodeError:
            pass
    return out


def merge_repo_wasm_extras(payload: dict[str, Any], existing: dict[str, Any] | None) -> dict[str, Any]:
    """Preserve non-secret lab/runtime fields when snapshot rebuild overwrites config.

    ``classify_jwt`` is never copied from disk — short-lived tokens are injected
    only into the Envoy runtime file via ``resolve_classify_service_token``.
    """
    if not existing:
        return payload
    out = dict(payload)
    for key in _REPO_PRESERVE_KEYS:
        val = existing.get(key)
        if val is not None and key not in out:
            out[key] = val
    return out
