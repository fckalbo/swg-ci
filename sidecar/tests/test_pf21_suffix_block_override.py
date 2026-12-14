"""W2-PF21 round 2 / N6: an override must win over a covering suffix BLOCK at the edge.

``lookup_l1`` (``my-wasm-filter/src/policy_snapshot.rs``) answers Block on any suffix
BLOCK *before* block_bloom. Round 1 put overridden hosts in block_bloom so the edge
Misses past list/suffix-*allow* answers; a covering suffix BLOCK still hard-blocks.

These tests drive the real suffix compiler and table. They show why a sidecar-only
"more specific suffix entry" cannot fix it without a Wasm change: the longest-match
walk never considers the full multi-label hostname as a candidate
(``suffix_table._dot_boundary_suffix_candidates`` / Rust ``dot_boundary_suffixes``),
so an exact ALLOW+SHARED shadow for the overridden host is never consulted.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_SHARED,
    VERDICT_ALLOW,
    VERDICT_BLOCK,
    SuffixRule,
    compile_suffix_rules,
    is_valid_suffix_rule,
)
from sidecar.app.edge_policy.suffix_rules import static_suffix_rules
from sidecar.app.edge_policy.suffix_table import SuffixTable, _dot_boundary_suffix_candidates
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.tests.test_pf21_override_edge_snapshot import (
    OverrideAwareRedis,
    _admin_override_write,
    _build,
    _wasm_l1_verdict,
)


def test_suffix_candidates_never_include_full_multi_label_host() -> None:
    """Quote: Python and Rust suffix walks only yield proper suffixes after each '.'."""
    host = "safe.evil.com"
    candidates = list(_dot_boundary_suffix_candidates(host))
    assert host not in candidates
    assert candidates == ["evil.com", "com"]


def test_psl_guard_drops_host_exact_shadow_for_subdomain_override() -> None:
    """``compile_suffix_rules`` keeps eTLD+1 blocks; a child host shadow is dropped."""
    assert is_valid_suffix_rule("evil.com") is True
    assert is_valid_suffix_rule("safe.evil.com") is False
    blob, meta = compile_suffix_rules(
        [
            SuffixRule("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
            SuffixRule("safe.evil.com", VERDICT_ALLOW, CDN_CLASS_SHARED),
        ]
    )
    assert meta["block"] == 1
    assert meta["allow_shared"] == 0
    assert meta["dropped_psl"] == 1
    table = SuffixTable.from_bytes(blob)
    match = table.lookup("safe.evil.com")
    assert match is not None
    assert match.verdict == VERDICT_BLOCK


def test_even_injected_host_shadow_loses_to_covering_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """If PSL is bypassed, longest-match still never sees the full-host shadow entry."""
    import sidecar.app.edge_policy.suffix_compiler as sc

    monkeypatch.setattr(sc, "is_valid_suffix_rule", lambda s: bool(s and "." in s))
    blob, meta = compile_suffix_rules(
        [
            SuffixRule("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
            SuffixRule("safe.evil.com", VERDICT_ALLOW, CDN_CLASS_SHARED),
        ]
    )
    assert meta["allow_shared"] == 1
    assert meta["block"] == 1
    table = SuffixTable.from_bytes(blob)
    # Shadow is in the table but not a lookup candidate for this host.
    assert table.lookup("safe.evil.com").verdict == VERDICT_BLOCK


def test_static_suffix_rules_emit_no_block_entries() -> None:
    """Production snapshot path: dedicated/shared/tenant wildcards are ALLOW only."""
    rules = static_suffix_rules({"acmecorp.com"})
    assert rules
    assert all(r.verdict == VERDICT_ALLOW for r in rules)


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
    redis = OverrideAwareRedis(allow={"unrelated.example"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, tmp_path


@pytest.mark.asyncio
async def test_allow_override_under_suffix_block_is_deferred_at_edge(env, monkeypatch) -> None:
    """Inject a real suffix BLOCK (categories/lists do not emit these today) and override."""
    redis, policy_dir = env

    def _rules_with_block(tenant_bases: set[str]):
        return static_suffix_rules(tenant_bases) + [
            SuffixRule("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
        ]

    monkeypatch.setattr(sb, "static_suffix_rules", _rules_with_block)
    await _build()
    assert _wasm_l1_verdict(policy_dir, "safe.evil.com") == "Block"

    await _admin_override_write(redis, "safe.evil.com", "allow")
    await _build()
    # Desired after a Wasm fix: Miss (defer to sidecar). Today: Block.
    assert _wasm_l1_verdict(policy_dir, "safe.evil.com") == "Miss"
    # Sibling still blocked by the suffix rule.
    assert _wasm_l1_verdict(policy_dir, "other.evil.com") == "Block"


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    yield


@pytest.mark.asyncio
async def test_sidecar_override_beats_suffix_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sidecar order (D14 / FA-080): override is applied before suffix_table.lookup_block."""
    from sidecar.app import classifier
    from sidecar.app.policy import repository
    from sidecar.app.policy import deps as policy_deps
    from sidecar.app.edge_policy import suffix_table as st

    policy_deps.set_classifier_facade(classifier)
    monkeypatch.setattr(database_mod, "redis_client", OverrideAwareRedis())

    async def _passthrough(fn, *args, **kwargs):
        return await fn(*args, **kwargs)

    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="allow"))
    monkeypatch.setattr(st, "lookup_block", lambda _d: True)

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(
            domain_blocklisted=False,
            domain_whitelisted=False,
            override="allow",
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))

    url = "https://safe.evil.com/x"
    kwargs = {
        "url": url,
        "safe_url": classifier.sanitize_url_for_logging(url),
        "method": "GET",
        "ja3_hash": "",
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": Identity(tenant_id="global", user_id="tester", claims={}, roles=[]),
        "classify_request": ClassifyRequest(url=url, method="GET"),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.hit_type == "override_allow"
    assert decision.response.get("decided_by") == "override"
