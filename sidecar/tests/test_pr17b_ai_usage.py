"""PR17b: AI usage observability + per-host policy templates."""

from __future__ import annotations

import pytest

from sidecar.app import config
from sidecar.app.m3 import ai_safe


def test_status_not_configured_when_ff_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", False)
    p = ai_safe.status_payload()
    assert p["configured"] is False
    assert p["status"] == "not_configured"
    assert p["claims"]["content_inspection"] is False
    assert p["claims"]["full_saas_api_casb"] is False
    assert "not content inspection" in (p.get("honesty") or "").lower() or "Not content inspection" in (
        p.get("honesty") or ""
    )


def test_decide_respects_monitor_template(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", True)
    d = ai_safe.decide_ai_safe(
        host="chatgpt.com",
        method="GET",
        policies={"chatgpt.com": {"template": "monitor"}},
    )
    assert d["action"] == "monitor"
    assert d["mode"] == "detect_only"


def test_decide_block_upload_template(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", True)
    d = ai_safe.decide_ai_safe(
        host="chatgpt.com",
        method="GET",
        policies={"chatgpt.com": {"template": "block_upload"}},
    )
    assert d["action"] == "block_upload"
    assert d["template"] == "block_upload"


def test_honesty_bans_safe_chatgpt_claim(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_CASB_AI_SAFE", True)
    d = ai_safe.decide_ai_safe(host="chatgpt.com", method="GET")
    h = (d.get("honesty") or "").lower()
    assert "safe chatgpt" in h or d["claims"]["safe_chatgpt"] is False
    assert d["claims"]["content_inspection"] is False


@pytest.mark.asyncio
async def test_usage_empty_without_mongo(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database

    monkeypatch.setattr(database, "mongo_collection", None)
    monkeypatch.setattr(database, "redis_client", None)
    u = await ai_safe.usage_from_proxy_logs(tenant_id="global", hours=24)
    assert u["content_inspection"] is False
    assert u["count"] == 0
    assert "not content inspection" in (u.get("honesty") or "").lower() or "Not content" in (
        u.get("honesty") or ""
    )
