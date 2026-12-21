"""W6F round 3: the internet check's Test button in the admin trail and rate limited; no IP as DNS name.

Security review of round 2 (reports/w6f-laba-internet-review-cursor.md):
* P3: ``POST /admin/network/internet-check/test`` was not audited and not rate limited, so a superadmin
  could make the appliance open TCP connections to public addresses with no trail. Now every Test is
  one trail entry (the admin, the addresses tested, the plain result) through the same helper as save
  and reset: no trail, no Test. At most 6 Tests a minute per admin, refused in plain words. swg-admin's
  ``configure network internet-check test`` uses the same route and says a refusal in plain words.
* P4: ``parse_dns_name("127.0.0.1")`` was accepted. An address is not a name: refused, with words.
* The accepted GatewayHigh5xxRatio mute during a line cut is said in the rule's description; the
  expression is unchanged.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from sidecar.app import database as database_mod
from sidecar.app import upstream_probe as probe
from sidecar.tests.test_logs_api import _mint_bearer
from sidecar.tests.test_w6f_r2_internet_check_settings import (  # noqa: F401 — fixtures
    URL,
    _actions,
    _BrokenTrail,
    _cli,
    api,
    checks,
    no_env,
    state,
)

REPO = Path(__file__).resolve().parents[2]
TYPED = {"tcp_targets": ["149.112.112.112:443", "9.9.9.9:443"], "dns_name": "example.net"}
GATEWAY_5XX_EXPR = (
    "(\n"
    '  sum(rate(envoy_http_downstream_rq_xx{envoy_http_conn_manager_prefix=~"ingress_.*",envoy_response_code_class="5"}[5m]))\n'
    "  /\n"
    '  clamp_min(sum(rate(envoy_http_downstream_rq_xx{envoy_http_conn_manager_prefix=~"ingress_.*"}[5m])), 0.0001)\n'
    ") > 0.30\n"
    'unless on() (min_over_time(max(swg_upstream_reachable{check="tcp"})[8m:1m]) == 0)\n'
)


# --- every Test is in the admin trail ----------------------------------------------------------------


def test_every_test_is_in_the_trail_with_the_admin_the_addresses_and_the_result(api, checks):
    client, headers, _rds, trail = api
    r = client.post(f"{URL}/test", json=TYPED, headers=headers("superadmin"))
    assert r.status_code == 200, r.text
    assert _actions(trail) == [("internet_check_test", "started"), ("internet_check_test", "completed")]
    done = trail.rows[-1]
    assert done["user_id"] == "alice"
    assert done["details"]["tcp_targets"] == TYPED["tcp_targets"]
    assert done["details"]["dns_name"] == "example.net"
    assert done["details"]["result"] == "reachable"
    assert done["details"]["result_text"].startswith("Reachable")


def test_a_failed_check_is_in_the_trail_in_plain_words(api, monkeypatch):
    client, headers, _rds, trail = api

    async def no_answer(targets, timeout=probe.TCP_TIMEOUT_S):
        return probe.Check(False, "no answer")

    async def dns_ok(resolvers, name, timeout=probe.DNS_TIMEOUT_S):
        return probe.Check(True, "a DNS server answered")

    monkeypatch.setattr(probe, "check_tcp", no_answer)
    monkeypatch.setattr(probe, "check_dns", dns_ok)
    monkeypatch.setattr(probe, "proxy_resolvers", lambda: [("10.9.8.7", 53)])
    assert client.post(f"{URL}/test", json=TYPED, headers=headers("superadmin")).json()["state"] == "unreachable"
    assert trail.rows[-1]["details"]["result"] == "unreachable"
    assert trail.rows[-1]["details"]["result_text"].startswith("Unreachable")


def test_no_trail_no_test(api, checks, monkeypatch):
    client, headers, _rds, _trail = api
    monkeypatch.setattr(database_mod, "admin_audit_collection", _BrokenTrail())
    r = client.post(f"{URL}/test", json=TYPED, headers=headers("superadmin"))
    assert r.status_code == 503
    assert checks["tcp"] == []  # nothing was connected to


# --- at most 6 Tests a minute per admin ---------------------------------------------------------------


def test_tests_are_rate_limited_per_admin_in_plain_words(api, checks, monkeypatch, tmp_path):
    client, headers, _rds, trail = api
    alice = headers("superadmin")
    for _ in range(6):
        assert client.post(f"{URL}/test", json=TYPED, headers=alice).status_code == 200
    r = client.post(f"{URL}/test", json=TYPED, headers=alice)
    assert r.status_code == 429, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "test_rate_limited"
    assert "6" in detail["message"] and "minute" in detail["message"]
    assert len(checks["tcp"]) == 6 and len(trail.rows) == 12  # the refused one did not run
    bob = {"Authorization": f"Bearer {_mint_bearer(monkeypatch, tmp_path, roles=['superadmin'], sub='bob')}"}
    assert client.post(f"{URL}/test", json=TYPED, headers=bob).status_code == 200  # per admin


def test_the_rate_limit_does_not_slow_saving(api, checks):
    client, headers, _rds, _trail = api
    h = headers("superadmin")
    for _ in range(6):
        assert client.post(f"{URL}/test", json=TYPED, headers=h).status_code == 200
    assert client.put(URL, json=TYPED, headers=h).status_code == 200


# --- swg-admin: the same route, refusals in plain words ----------------------------------------------


def test_swg_admin_test_uses_the_same_route_and_says_a_refusal_plainly(monkeypatch, capsys):
    mod = _cli()
    sent: list[tuple] = []
    answers = [
        (200, {"state": "reachable", "tcp": {"ok": True}, "dns": {"ok": True}}),
        (429, {"detail": {"code": "test_rate_limited", "message": "Too many tests: at most 6 a minute."}}),
    ]

    def fake_http(method, path, body=None, token="", *, query=None, timeout=30.0):
        sent.append((method, path, body, token))
        return answers[len(sent) - 1]

    monkeypatch.setattr(mod, "_require_token", lambda roles=None: f"token-for-{roles}")
    monkeypatch.setattr(mod, "_http_json", fake_http)
    assert mod.main(["configure", "network", "internet-check", "test", "--targets", "149.112.112.112:443"]) == 0
    assert mod.main(["configure", "network", "internet-check", "test"]) == 1
    assert sent == [
        ("POST", f"{URL}/test", {"tcp_targets": ["149.112.112.112:443"]}, "token-for-superadmin"),
        ("POST", f"{URL}/test", {}, "token-for-superadmin"),
    ]
    err = capsys.readouterr().err
    assert "error: Too many tests: at most 6 a minute." in err


# --- P4: an address is not a DNS name -----------------------------------------------------------------


@pytest.mark.parametrize("raw", ["127.0.0.1", "8.8.8.8", "10.0.0.1.", "1.2.3", "192.168.1.1"])
def test_an_ip_literal_is_not_a_dns_name(raw):
    assert probe.parse_dns_name(raw) is None
    assert probe.Settings.from_env({"SWG_UPSTREAM_PROBE_DNS_NAME": raw}).dns_name is None


def test_names_still_pass():
    assert probe.parse_dns_name("example.com") == "example.com"
    assert probe.parse_dns_name("1password.com") == "1password.com"
    assert probe.parse_dns_name("a1.b2.example") == "a1.b2.example"


def test_save_refuses_an_address_as_dns_name_with_words(api):
    client, headers, rds, trail = api
    r = client.put(URL, json={"tcp_targets": ["9.9.9.9:443"], "dns_name": "127.0.0.1"}, headers=headers("superadmin"))
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "dns_name_refused" and "not an address" in detail["message"]
    assert trail.rows == []


# --- the accepted GatewayHigh5xxRatio mute is said, its expression unchanged --------------------------


def test_gateway_5xx_rule_says_why_it_is_muted_during_a_line_cut():
    doc = yaml.safe_load((REPO / "monitoring/prometheus/alert-rules.yml").read_text(encoding="utf-8"))
    rules = [r for g in doc["groups"] for r in g["rules"] if r.get("alert") == "GatewayHigh5xxRatio"]
    assert len(rules) == 1
    rule = rules[0]
    assert rule["expr"] == GATEWAY_5XX_EXPR
    text = rule["annotations"]["description"]
    assert "Muted for 8 minutes while the internet check fails" in text
    assert "cannot be reached" in text and "InternetUnreachable" in text
