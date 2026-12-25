"""Stable content fingerprint for edge policy snapshot inputs."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .. import config

# Covers bloom index math + plugin-bundle field set. Bump when either changes so an
# upgrade alone forces publish_new_version even with unchanged Redis inputs (W2-PF23-r2).
# 1 = pre-u64-wrap bloom / no override_exact_b64 (legacy hashes omitted this field).
# 2 = u64-wrapping bloom indexes + optional override_exact_b64 in the plugin bundle.
SNAPSHOT_FORMAT_VERSION = 2


def compute_policy_content_hash(
    *,
    tenant_id: str,
    allow_bloom_domains: list[str],
    block_bloom_domains: list[str],
    exact_allow: list[str],
    exact_block: list[str],
    tenant_wildcard_bases: set[str],
    category_licensed: bool,
    override_hosts: set[str] | None = None,
    scoped: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> str:
    """SHA-256 of canonical policy inputs (stable across rebuilds with same data).

    ``scoped``: the W11-S05 bundle fields (``scoped_set.scoped_bundle_fields``). Hashed only when non-empty, so
    an empty scoped set leaves the hash, the version and the bundle exactly as before.

    ``suffix_allow_expires``: the W11 s07a tenant base end times (base -> unix ms). Hashed only when non-empty, the
    same way: a new or moved end time publishes a new version (also the first build after an upgrade, when a live
    base already had one), and with none the hash is as before.
    """
    payload: dict[str, Any] = {
        "tenant_id": tenant_id,
        "allow_bloom": sorted(allow_bloom_domains),
        "block_bloom": sorted(block_bloom_domains),
        "exact_allow": exact_allow,
        "exact_block": exact_block,
        "tenant_wildcard_bases": sorted(tenant_wildcard_bases),
        "override_hosts": sorted(override_hosts or ()),
        "bloom_bits": config.EDGE_POLICY_BLOOM_BITS,
        "bloom_hashes": config.EDGE_POLICY_BLOOM_HASHES,
        "category_licensed": category_licensed,
        "enforce": config.EDGE_POLICY_ENFORCE,
        "shadow": config.EDGE_POLICY_SHADOW,
        "fail_open": config.fail_open_on_degraded(wasm=True),
        "snapshot_format_version": SNAPSHOT_FORMAT_VERSION,
    }
    if scoped:
        payload["scoped"] = scoped
    if suffix_allow_expires:
        payload["suffix_allow_expires"] = {str(k): int(v) for k, v in sorted(suffix_allow_expires.items())}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def stable_version_from_hash(content_hash: str) -> int:
    """Derive a stable positive int Wasm bundle version from content hash."""
    return int(content_hash[:12], 16) or 1
