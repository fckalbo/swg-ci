"""PR17: CASB AI-safe + shadow catalog gen-AI hosts."""

from __future__ import annotations

import pytest

from sidecar.app import config
from sidecar.app.analytics.shadow_catalog import lookup_baseline
from sidecar.app.m3 import ai_safe, casb


def test_ai_safe_detect_only_when_ff_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", False)
    d = ai_safe.decide_ai_safe(host="chatgpt.com", path="/", method="GET")
    assert d["ai_host"] is True
    assert d["action"] == "monitor"
    assert d["mode"] == "detect_only"
    assert "not full saas api casb" in str((d.get("honesty") or "")).lower()


def test_ai_safe_enforce_get_post(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", True)
    get_d = ai_safe.decide_ai_safe(host="chatgpt.com", path="/", method="GET")
    assert get_d["action"] == "allow_view"
    assert get_d["mode"] == "enforce"
    post_d = ai_safe.decide_ai_safe(host="chatgpt.com", path="/backend-api/conversation", method="POST")
    assert post_d["action"] == "block_upload"
    non = ai_safe.decide_ai_safe(host="example.com", path="/", method="GET")
    assert non["ai_host"] is False


@pytest.mark.asyncio
async def test_casb_decide_routes_ai_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", True)

    async def _empty_rules(**_kwargs):
        return []

    monkeypatch.setattr(casb, "list_rules", _empty_rules)
    d = await casb.decide(host="copilot.microsoft.com", path="/", method="GET")
    assert d["ai_host"] is True
    assert d["action"] == "allow_view"


def test_shadow_catalog_scores_gen_ai() -> None:
    host, tier, score = lookup_baseline("chatgpt.com")
    assert host == "chatgpt.com"
    assert tier is not None
    assert score >= 70
