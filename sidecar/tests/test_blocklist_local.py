"""Unit tests for blocklist_local in-memory replica."""

from __future__ import annotations

import pytest

from sidecar.app import blocklist_local, config


@pytest.mark.asyncio
async def test_blocklist_local_overlay_and_bulk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({"evil.example"})
    assert blocklist_local.is_domain_blocklisted("global", "evil.example")
    assert not blocklist_local.is_domain_blocklisted("global", "good.example")
    blocklist_local.note_local_add("global", "newbad.example")
    assert blocklist_local.is_domain_blocklisted("global", "newbad.example")


@pytest.mark.asyncio
async def test_blocklist_load_failure_uses_sentinel_not_empty_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failed bulk load marks tenant for live Redis fallback instead of empty allow-all set."""
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()

    async def noop_refresh(_tid: str) -> None:
        return

    monkeypatch.setattr(blocklist_local, "refresh_tenant_from_redis", noop_refresh)

    await blocklist_local.ensure_tenant_loaded("global")
    assert blocklist_local.requires_live_redis("global")
    assert not blocklist_local.is_domain_blocklisted("global", "evil.example")


def test_www_alias_matches_apex_blocklist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({"facebook.com"})
    assert blocklist_local.is_domain_blocklisted("global", "facebook.com")
    assert blocklist_local.is_domain_blocklisted("global", "www.facebook.com")
    assert not blocklist_local.is_domain_blocklisted("global", "m.facebook.com")


def test_www_alias_matches_www_blocklist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({"www.facebook.com"})
    assert blocklist_local.is_domain_blocklisted("global", "facebook.com")
    assert blocklist_local.is_domain_blocklisted("global", "www.facebook.com")
