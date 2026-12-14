"""W7: SaaS RBI capacity overflow — no generic Goblin hop new-session fallback."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app.policy import service as policy_service
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app import rbi_service


@pytest.mark.asyncio
async def test_rbi_busy_page_on_capacity_full(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy_service.config, "RBI_OVERFLOW_ACTION", "busy_page")
    monkeypatch.setattr(policy_service.config, "RBI_MAX_SESSIONS", 2)

    async def _handoff(**_kwargs):
        return {"status": "capacity_full", "active": 2, "max_sessions": 2}

    monkeypatch.setattr(rbi_service, "begin_saas_rbi_launch", _handoff)
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()

    decision = await policy_service._rbi_decision(
        clf=clf,
        url="https://chatgpt.com/",
        method="GET",
        score=0.0,
        reason="saas_rbi_host",
        hit_type="saas_rbi_host",
        background_tasks=BackgroundTasks(),
        user_id="u1",
        peer_ip="10.0.0.1",
        ja3_hash="",
        channel="web",
        _timing=None,
    )
    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.response["reason"] == "rbi_capacity_full"
    assert decision.response["scan_path"] == "rbi_capacity_full"
    assert "sessions/new" not in str(decision.response.get("redirect_url") or "")
    assert "seats are busy" in (decision.response.get("block_html") or "").lower()


@pytest.mark.asyncio
async def test_rbi_degrade_allow_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy_service.config, "RBI_OVERFLOW_ACTION", "degrade")

    async def _handoff(**_kwargs):
        return {"status": "create_failed", "active": 2, "max_sessions": 2}

    monkeypatch.setattr(rbi_service, "begin_saas_rbi_launch", _handoff)
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()

    decision = await policy_service._rbi_decision(
        clf=clf,
        url="https://chatgpt.com/",
        method="GET",
        score=0.0,
        reason="saas_rbi_host",
        hit_type="saas_rbi_host",
        background_tasks=BackgroundTasks(),
        user_id="u1",
        peer_ip=None,
        ja3_hash="",
        channel="web",
        _timing=None,
    )
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["verdict"] == "allow"
    assert decision.response["scan_path"] == "rbi_overflow_degraded"
    assert decision.response.get("degraded") is True


@pytest.mark.asyncio
async def test_rbi_reuse_returns_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _handoff(**_kwargs):
        return {
            "status": "reuse",
            "connect_url": "https://hop.example/#/connect/abc",
            "redirect_url": "https://hop.example/#/connect/abc",
            "active": 1,
            "max_sessions": 2,
        }

    monkeypatch.setattr(rbi_service, "begin_saas_rbi_launch", _handoff)
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()

    decision = await policy_service._rbi_decision(
        clf=clf,
        url="https://chatgpt.com/",
        method="GET",
        score=0.0,
        reason="saas_rbi_host",
        hit_type="saas_rbi_host",
        background_tasks=BackgroundTasks(),
        user_id="u1",
        peer_ip=None,
        ja3_hash="",
        channel="web",
        _timing=None,
    )
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["verdict"] == "rbi"
    assert decision.response["redirect_url"] == "https://hop.example/#/connect/abc"
    assert decision.response.get("rbi_reuse") is True


def test_capacity_busy_html_mentions_capacity_not_dlp_block() -> None:
    html = rbi_service.capacity_busy_html(active=2, max_sessions=2, target_url="https://x")
    assert "capacity" in html.lower()
    assert "Amastan" in html
    assert "rbi_capacity_full" not in html
    assert "sessions/new" not in html
    assert "Goblin" not in html
