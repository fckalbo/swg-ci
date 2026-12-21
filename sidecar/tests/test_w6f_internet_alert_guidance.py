"""W6F LABA-05 (P1): a cut internet line opens one System alert (bell and chat) in plain words.

Path: the sidecar's upstream probe sets swg_upstream_reachable / swg_upstream_probe_last_run_timestamp_
seconds; Prometheus (every shipped layout loads monitoring/prometheus/alert-rules.yml) fires the rules
below; Alertmanager -> inbox sync (bell) -> dispatch (chat for the system category). The rule timing is
tested with promtool in tests/prometheus/alert-rules-w6f-internet.test.yml.
"""

from __future__ import annotations

from pathlib import Path

import yaml

try:
    from app.notifications import dispatch, inbox, preferences
except ImportError:  # pragma: no cover — laptop `PYTHONPATH=repo` layout
    from sidecar.app.notifications import dispatch, inbox, preferences

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "monitoring/prometheus/alert-rules.yml"
ALERTS = {
    "InternetUnreachable": "critical",
    "InternetDnsNotAnswering": "critical",
    "InternetCheckNotRunning": "warning",
}


def _rules() -> dict[str, dict]:
    doc = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    return {r["alert"]: r for g in doc["groups"] for r in g["rules"] if "alert" in r}


def test_rules_exist_with_their_severity():
    rules = _rules()
    for name, severity in ALERTS.items():
        assert name in rules, f"{name} missing from {RULES}"
        assert rules[name]["labels"]["severity"] == severity
        assert "swg_upstream_" in rules[name]["expr"]


def test_rules_read_the_probe_metrics_only():
    rules = _rules()
    assert 'swg_upstream_reachable{check="tcp"}' in rules["InternetUnreachable"]["expr"]
    assert 'swg_upstream_reachable{check="dns"}' in rules["InternetDnsNotAnswering"]["expr"]
    assert "swg_upstream_probe_last_run_timestamp_seconds" in rules["InternetCheckNotRunning"]["expr"]


def test_alerts_are_system_alerts_delivered_to_chat():
    for name, severity in ALERTS.items():
        assert preferences.category_for(name, severity) == "system", name
    assert "system" in dispatch.CHAT_CATEGORIES


def test_alerts_carry_plain_guidance():
    for name in ALERTS:
        assert name in inbox.GUIDANCE, name
        title, todo = inbox.GUIDANCE[name]
        assert title and todo
        for jargon in ("TCP", "upstream", "swg_", "probe", "Prometheus", "Envoy"):
            assert jargon not in title, (name, title)
    title, todo = inbox.GUIDANCE["InternetUnreachable"]
    assert "internet" in title.lower()
    assert "not a problem with" in todo.lower() or "line" in todo.lower()
    title, _ = inbox.GUIDANCE["InternetDnsNotAnswering"]
    assert "dns" in title.lower()


def test_rule_summaries_are_plain_words():
    rules = _rules()
    for name in ALERTS:
        summary = rules[name]["annotations"]["summary"]
        assert summary == inbox.GUIDANCE[name][0], f"{name}: the alert summary and the inbox title differ"


def test_gateway_5xx_alert_does_not_blame_the_gateway_while_the_line_is_down():
    """With the line cut the proxy now answers the plain-words page (503) at once, so the 5xx ratio
    rises; its own text blames a stale classify JWT or the sidecars. It must stay quiet while the
    internet alert explains the cause (one alert, the right one)."""
    expr = _rules()["GatewayHigh5xxRatio"]["expr"]
    assert 'swg_upstream_reachable{check="tcp"}' in expr
    assert "unless" in expr
