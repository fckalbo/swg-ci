"""W2-B1: the sidecar half of F-005 / P3-2 / P3-4 and the W2-A review's P4-1, P4-3.

- P3-2: the Wasm L2 key now carries the port, so a name tunnel with inspection off is cacheable again, but
  only when the filter says its key is port-bound (``x-amastan-l2-port: 1``; an older filter keeps getting
  ``cacheable: false``). Refusals, IP tunnels and anything inspected stay uncacheable.
- P3-4: plain HTTP (and upgrades) to an IP literal follows the CONNECT rule for IP literals: refused unless
  allow-listed; an IP on the block list is refused. The Wasm filter sends every IP literal to classify.
- P4-1: ``SWG_TLS_INSPECT_BYPASS`` entries written ``*.bank.com`` or ``bank.com.`` are read as ``bank.com``,
  with one warning.
- P4-3: a CONNECT authority with ``@`` (userinfo) is refused "bad CONNECT target".
"""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import connect_policy as cp
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import get_tenant_key
from sidecar.tests.test_classify_branches import _override_identity, _patch_lifespan

# The contract with my-wasm-filter (dispatch_classify_call sends it): pinned as a literal on both sides.
KEYED = {"x-amastan-l2-port": "1"}


def decide(target, *, inspection=True, extra=(), allowed_ips=(), blocked_ips=(), operator=()):
    return cp.decide_connect(target, inspection=inspection, extra_ports=frozenset(extra),
                             ip_allowed=lambda ip: ip in allowed_ips, ip_blocked=lambda ip: ip in blocked_ips,
                             operator_suffixes=tuple(operator))


def _client(monkeypatch, *, inspection=True, bypass=None):
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", inspection)
    if bypass is None:
        monkeypatch.delenv("SWG_TLS_INSPECT_BYPASS", raising=False)
    else:
        monkeypatch.setenv("SWG_TLS_INSPECT_BYPASS", bypass)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    return TestClient(app_main.app)


@pytest.fixture
def _no_override():
    yield
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


def _seed(client, key, *values):
    async def _go():
        await database_mod.redis_client.sadd(get_tenant_key(key, tenant_id="global"), *values)

    client.portal.call(_go)


# ---- P3-2: name tunnels cacheable again with inspection off (port-bound key only)


def test_the_cacheable_rule_per_decision_type() -> None:
    assert cp.PORT_KEYED_HEADER == "x-amastan-l2-port"
    off = dict(inspection=False)
    assert cp.connect_cacheable(decide("example.com:443", **off), port_keyed=True)
    assert cp.connect_cacheable(decide("site.test:8443", extra=[8443], **off), port_keyed=True)
    assert not cp.connect_cacheable(decide("example.com:443", **off), port_keyed=False), "an older filter"
    assert not cp.connect_cacheable(decide("example.com:443"), port_keyed=True), "inspected"
    assert not cp.connect_cacheable(decide("push.apple.com:443"), port_keyed=True), "never-inspect, inspection on"
    assert not cp.connect_cacheable(decide("1.2.3.4:443", allowed_ips=["1.2.3.4"], **off), port_keyed=True)
    assert not cp.connect_cacheable(decide("example.com:22", **off), port_keyed=True), "a refusal"
    assert not cp.connect_cacheable(decide("1.2.3.4:443", **off), port_keyed=True)


def test_name_tunnel_cacheable_only_with_inspection_off(monkeypatch, _no_override) -> None:
    body = {"url": "https://example.com:443", "method": "CONNECT"}
    with _client(monkeypatch, inspection=False) as client:
        keyed = client.post("/classify/fast", json=body, headers=KEYED).json()
        legacy = client.post("/classify/fast", json=body).json()
        refused = client.post("/classify/fast", json={**body, "url": "https://example.com:22"}, headers=KEYED).json()
        _seed(client, "swg:whitelist", "104.20.26.136")
        ip = client.post("/classify/fast", json={**body, "url": "https://104.20.26.136:443"}, headers=KEYED).json()
    with _client(monkeypatch, inspection=True) as client:
        inspected = client.post("/classify/fast", json=body, headers=KEYED).json()
    assert keyed["verdict"] == "allow" and keyed["inspect"] is False
    assert keyed.get("cacheable", True) is True, keyed
    assert legacy["verdict"] == "allow" and legacy["cacheable"] is False, "a portless key must never cache a tunnel"
    assert (refused["verdict"], refused["cacheable"]) == ("block", False)
    assert (ip["verdict"], ip["inspect"], ip["cacheable"]) == ("allow", False, False)
    assert (inspected["verdict"], inspected["inspect"], inspected["cacheable"]) == ("allow", True, False)


def test_an_uncacheable_answer_stays_uncacheable_on_a_name_tunnel() -> None:
    """A per-user or degraded answer (D14, W2-C) marked cacheable:false is never made cacheable here."""
    from sidecar.app import classifier_routes

    tunnel = decide("example.com:443", inspection=False)
    out = classifier_routes._with_connect_flags({"verdict": "allow", "cacheable": False}, tunnel, port_keyed=True)
    assert out["cacheable"] is False and out["inspect"] is False
    out = classifier_routes._with_connect_flags({"verdict": "allow"}, tunnel, port_keyed=True)
    assert "cacheable" not in out and out["inspect"] is False


# ---- P3-4: plain HTTP to an IP literal


@pytest.mark.parametrize(
    "url,allowed,blocked,refused,reason",
    [
        ("http://198.51.100.8/", (), (), True, cp.REASON_IP),
        ("http://198.51.100.8:2222/ws", (), (), True, cp.REASON_IP),
        ("http://[2001:db8::1]/", (), (), True, cp.REASON_IP),
        ("http://user@198.51.100.8/", (), (), True, cp.REASON_IP),
        ("http://198.51.100.8./", (), (), True, cp.REASON_IP),
        ("https://198.51.100.8/x", (), (), True, cp.REASON_IP),
        ("http://198.51.100.9/", ("198.51.100.9",), (), False, None),
        ("http://198.51.100.7/", ("198.51.100.7",), ("198.51.100.7",), True, cp.REASON_BLOCKED_IP),
        ("http://example.com/", (), (), False, None),
        ("http://1.2.3.4.example.com/", (), (), False, None),
    ],
)
def test_plain_ip_decision(url, allowed, blocked, refused, reason) -> None:
    d = cp.decide_plain_ip(url, ip_allowed=lambda ip: ip in allowed, ip_blocked=lambda ip: ip in blocked)
    if refused:
        assert d is not None and (d.action, d.reason) == ("refuse", reason), d
    else:
        assert d is None, d


def test_plain_http_to_an_ip_is_refused_unless_allow_listed(monkeypatch, _no_override) -> None:
    from sidecar.app import classifier_routes

    rows = []

    async def _log(**kw):
        rows.append(kw)

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", _log)
    with _client(monkeypatch) as client:
        _seed(client, "swg:whitelist", "198.51.100.9", "198.51.100.7")
        _seed(client, "swg:blocklist", "198.51.100.7")
        other = client.post("/classify", json={"url": "http://198.51.100.8/", "method": "GET"}).json()
        upgrade = client.post("/classify", json={"url": "http://198.51.100.8:8080/ws", "method": "GET"}).json()
        allowed = client.post("/classify", json={"url": "http://198.51.100.9/", "method": "GET"}).json()
        blocked = client.post("/classify", json={"url": "http://198.51.100.7/", "method": "GET"}).json()
        post = client.post("/classify/fast", json={"url": "http://198.51.100.8/up", "method": "POST"}).json()
        name = client.post("/classify", json={"url": "http://example.com/", "method": "GET"}).json()
        email = client.post("/classify", json={"url": "http://198.51.100.8/", "method": "GET",
                                               "channel": "email"}).json()
    assert (other["verdict"], other["reason"], other["cacheable"]) == ("block", cp.REASON_IP, False)
    assert cp.REASON_IP in other["block_html"]
    assert (upgrade["verdict"], upgrade["reason"]) == ("block", cp.REASON_IP)
    assert (post["verdict"], post["reason"]) == ("block", cp.REASON_IP)
    assert allowed["verdict"] == "allow" and allowed.get("reason") != cp.REASON_IP
    assert (blocked["verdict"], blocked["reason"]) == ("block", cp.REASON_BLOCKED_IP)
    assert name.get("reason") not in (cp.REASON_IP, cp.REASON_BLOCKED_IP)
    assert email.get("reason") != cp.REASON_IP, "the rule is the proxy's (channel web)"
    mine = [(r["verdict"], r["reason"]) for r in rows if r.get("reason") in (cp.REASON_IP, cp.REASON_BLOCKED_IP)]
    assert mine.count(("block", cp.REASON_IP)) == 3 and mine.count(("block", cp.REASON_BLOCKED_IP)) == 1, rows


# ---- P4-1: operator never-inspect entries


def test_bypass_entries_are_normalised_with_one_warning(caplog) -> None:
    raw = " *.bank.example , mybank.example. ,.lead.example, *.both.example., ok.example, *bad.example, * "
    with caplog.at_level(logging.WARNING):
        first = cp.operator_suffixes_from_env(raw)
        again = cp.operator_suffixes_from_env(raw)
    assert first == again == ("bank.example", "mybank.example", "lead.example", "both.example", "ok.example")
    warned = [m for m in caplog.messages if "SWG_TLS_INSPECT_BYPASS" in m]
    assert len(warned) == 1, warned
    for entry in ("*.bank.example", "mybank.example.", "*.both.example.", "*bad.example"):
        assert entry in warned[0], warned
    for host in ("online.bank.example:443", "bank.example:443", "www.mybank.example:443"):
        d = decide(host, operator=first)
        assert (d.action, d.reason) == ("tunnel", cp.NOT_INSPECTED_OPERATOR), host
    assert decide("bad.example:443", operator=first).action == "inspect"
    assert cp.operator_suffixes_from_env(None) == () and cp.operator_suffixes_from_env("") == ()


def test_a_wildcard_bypass_entry_works_through_the_classify_route(monkeypatch, _no_override) -> None:
    with _client(monkeypatch, bypass="*.mybank.example") as client:
        r = client.post("/classify/fast", json={"url": "https://online.mybank.example:443",
                                                 "method": "CONNECT"}).json()
    assert r["verdict"] == "allow" and r["inspect"] is False, r


# ---- P4-3: userinfo in a CONNECT authority


@pytest.mark.parametrize("target", ["a@1.2.3.4:443", "https://a@1.2.3.4:443", "user@example.com:443",
                                    "https://u:p@site.test:8443", "@example.com:443"])
def test_userinfo_in_a_connect_authority_is_refused(target) -> None:
    d = decide(target, extra=[8443], allowed_ips=["1.2.3.4"])
    assert (d.action, d.reason) == ("refuse", cp.REASON_BAD_TARGET), d
    assert cp.parse_target(target) is None


def test_userinfo_refused_through_the_classify_route(monkeypatch, _no_override) -> None:
    with _client(monkeypatch) as client:
        _seed(client, "swg:whitelist", "140.82.121.3")
        r = client.post("/classify/fast", json={"url": "https://a@140.82.121.3:443", "method": "CONNECT"}).json()
    assert (r["verdict"], r["reason"], r["cacheable"]) == ("block", cp.REASON_BAD_TARGET, False)
