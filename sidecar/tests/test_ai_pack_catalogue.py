"""AI app catalogue: loader, host matching, guard payload, derived legacy lists."""

from __future__ import annotations

from pathlib import Path

import pytest

from sidecar.app import config
from sidecar.app.ai_pack.catalogue import (
    CLASSES,
    MODES,
    CatalogueError,
    app_for_host,
    guard_plugin_payload,
    load_catalogue,
)
from sidecar.app.analytics.shadow_catalog import SHADOW_CATEGORY

ROOT = Path(__file__).resolve().parents[2]
REAL = ROOT / "config/ai-guard/catalogue.yaml"


def _write(tmp_path, *, hosts=("x.com",), mode="check", cls="chat", fail_mode="open",
           version="1", extra_app="", drop=None):
    fields = {
        "id": "x", "name": "X", "class": cls, "hosts": list(hosts),
        "mode": mode, "fail_mode": fail_mode,
    }
    if drop:
        fields.pop(drop)
    import json

    lines = [f"version: {version}", "apps:", "  - " + "\n    ".join(
        f"{k}: {json.dumps(v)}" for k, v in fields.items())]
    text = "\n".join(lines) + "\n" + extra_app
    p = tmp_path / "cat.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_catalogue_loads():
    cat = load_catalogue(REAL)
    ids = {a.id for a in cat.apps}
    assert {"chatgpt", "claude", "gemini", "perplexity", "deepseek", "mistral",
            "openai_api", "anthropic_api", "mistral_api", "gemini_api", "deepseek_api"} <= ids
    assert all(a.mode in MODES and a.app_class in CLASSES and a.fail_mode in ("open", "closed")
               for a in cat.apps)


def test_no_host_belongs_to_two_apps():
    cat = load_catalogue(REAL)
    hosts = [h for a in cat.apps for h in a.hosts]
    assert len(hosts) == len(set(hosts))


@pytest.mark.parametrize("bad", ["*", "chatgpt.com/path", "a b.com", "*.com", "x.com\n  evil: 1",
                                 "http://x.com"])
def test_bad_host_is_refused(tmp_path, bad):
    with pytest.raises(CatalogueError):
        load_catalogue(_write(tmp_path, hosts=[bad]))


@pytest.mark.parametrize("kw", [{"mode": "nope"}, {"cls": "nope"}, {"fail_mode": "nope"},
                                {"version": "one"}, {"drop": "name"}, {"drop": "hosts"}])
def test_bad_fields_are_refused(tmp_path, kw):
    with pytest.raises(CatalogueError):
        load_catalogue(_write(tmp_path, **kw))


def test_duplicate_id_is_refused(tmp_path):
    p = _write(tmp_path)
    p.write_text(p.read_text() + p.read_text().split("apps:\n")[1], encoding="utf-8")
    with pytest.raises(CatalogueError, match="x"):
        load_catalogue(p)


def test_app_for_host_spellings():
    cat = load_catalogue(REAL)
    for spelled in ("chatgpt.com", "ChatGPT.com", "chatgpt.com.", "chatgpt.com:443",
                    "cdn.chatgpt.com"):
        assert app_for_host(cat, spelled).id == "chatgpt"
    assert app_for_host(cat, "notchatgpt.com") is None


def test_payload_lists_checked_apps_only():
    cat = load_catalogue(REAL)
    on = guard_plugin_payload(cat, enabled=True)
    assert on["enabled"] is True and on["workers"] == 2
    assert "copilot" not in {a["id"] for a in on["apps"]}
    assert guard_plugin_payload(cat, enabled=False) == {"enabled": False, "workers": 2, "apps": []}


def test_legacy_lists_follow_the_catalogue():
    assert {"chat.deepseek.com", "chat.mistral.ai", "chatgpt.com"} <= config.CASB_AI_SAFE_HOSTS
    assert SHADOW_CATEGORY["chat.deepseek.com"] == "gen_ai"


_RISK = {"trains_on_data": "Not on business plans", "data_location": "US", "company_plan": "Team",
         "tenant_header": "none", "as_of": "2026-11-01", "source": "https://example.com/terms"}


def _with_risk(tmp_path, risk):
    import json

    p = tmp_path / "risk.yaml"
    p.write_text("version: 1\napps:\n  - id: x\n    name: X\n    class: chat\n    hosts: [x.com]\n"
                 "    mode: check\n    fail_mode: open\n    risk: " + json.dumps(risk) + "\n", encoding="utf-8")
    return p


def test_risk_block_is_all_or_nothing(tmp_path):
    assert load_catalogue(_with_risk(tmp_path, _RISK)).apps[0].risk == _RISK
    assert load_catalogue(_write(tmp_path)).apps[0].risk is None
    five = {k: v for k, v in _RISK.items() if k != "tenant_header"}
    with pytest.raises(CatalogueError):
        load_catalogue(_with_risk(tmp_path, five))
    with pytest.raises(CatalogueError):
        load_catalogue(_with_risk(tmp_path, {**_RISK, "extra": "x"}))
    with pytest.raises(CatalogueError):
        load_catalogue(_with_risk(tmp_path, {**_RISK, "source": "http://example.com/terms"}))
    with pytest.raises(CatalogueError):
        load_catalogue(_with_risk(tmp_path, {**_RISK, "as_of": "2026-13-45"}))
    with pytest.raises(CatalogueError):
        load_catalogue(_with_risk(tmp_path, {**_RISK, "data_location": "x" * 201}))
