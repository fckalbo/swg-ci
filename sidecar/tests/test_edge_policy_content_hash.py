"""Edge policy content hash stability."""

from __future__ import annotations

from sidecar.app.edge_policy.content_hash import (
    compute_policy_content_hash,
    stable_version_from_hash,
)


def test_content_hash_stable_for_same_inputs() -> None:
    kwargs = dict(
        tenant_id="global",
        allow_bloom_domains=["a.com", "b.com"],
        block_bloom_domains=["bad.com"],
        exact_allow=["a.com"],
        exact_block=["bad.com"],
        tenant_wildcard_bases={"corp.local"},
        category_licensed=False,
    )
    h1 = compute_policy_content_hash(**kwargs)
    h2 = compute_policy_content_hash(**kwargs)
    assert h1 == h2
    assert len(h1) == 64
    assert stable_version_from_hash(h1) == stable_version_from_hash(h2)


def test_content_hash_changes_when_blocklist_changes() -> None:
    base = dict(
        tenant_id="global",
        allow_bloom_domains=[],
        block_bloom_domains=["bad.com"],
        exact_allow=[],
        exact_block=[],
        tenant_wildcard_bases=set(),
        category_licensed=False,
    )
    h1 = compute_policy_content_hash(**base)
    h2 = compute_policy_content_hash(**{**base, "block_bloom_domains": ["worse.com"]})
    assert h1 != h2
