"""F-084 (W2-A): no raw tunnel through the proxy. The CONNECT decision table (CTO rulings, 30 Nov).

- Ports: 443, plus the admin's list (1-65535); anything else is refused "port not allowed".
- IP literals: refused "IP address destination" unless on the allow list; an IP on the block list is
  refused. An allow-listed IP is inspected by its SNI when inspection is on, else tunnelled and logged
  "not inspected".
- Names: inspected when inspection is on; the built-in never-inspect list and the operator's bypass list
  stay uninspected by name only and on 443 only; a name the bump cannot mint for is refused.
  Inspection off: names on an allowed port are tunnelled and logged "not inspected".
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import connect_policy as cp
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import get_tenant_key
from sidecar.tests.test_classify_branches import _override_identity, _patch_lifespan

ON, OFF = True, False


def decide(target, *, inspection=ON, extra=(), allowed_ips=(), blocked_ips=(), operator=()):
    return cp.decide_connect(target, inspection=inspection, extra_ports=frozenset(extra),
                             ip_allowed=lambda ip: ip in allowed_ips, ip_blocked=lambda ip: ip in blocked_ips,
                             operator_suffixes=tuple(operator))


@pytest.mark.parametrize(
    "target,kwargs,action,reason",
    [
        # ports
        ("140.82.121.3:22", {}, "refuse", cp.REASON_PORT),
        ("github.com:22", {}, "refuse", cp.REASON_PORT),
        ("github.com:22", {"inspection": OFF}, "refuse", cp.REASON_PORT),
        ("site.test:8443", {"extra": [8443]}, "inspect", None),
        ("site.test:8443", {"extra": [8443], "inspection": OFF}, "tunnel", cp.NOT_INSPECTED_OFF),
        ("1.2.3.4:8443", {"extra": [8443]}, "refuse", cp.REASON_IP),
        ("https://example.com", {}, "inspect", None),          # no port: https, 443
        ("example.com:443", {}, "inspect", None),
        # IP literals
        ("104.20.26.136:443", {}, "refuse", cp.REASON_IP),
        ("104.20.26.136:443", {"inspection": OFF}, "refuse", cp.REASON_IP),
        ("[2001:db8::1]:443", {}, "refuse", cp.REASON_IP),
        ("104.20.26.136:443", {"allowed_ips": ["104.20.26.136"]}, "inspect", None),
        ("104.20.26.136:443", {"allowed_ips": ["104.20.26.136"], "inspection": OFF}, "tunnel", cp.NOT_INSPECTED_IP),
        ("104.20.26.136:443", {"allowed_ips": ["104.20.26.136"], "blocked_ips": ["104.20.26.136"]}, "refuse",
         cp.REASON_BLOCKED_IP),
        ("104.20.26.136:22", {"allowed_ips": ["104.20.26.136"]}, "refuse", cp.REASON_PORT),
        # deliberate uninspected names: by name, on 443 only
        ("www.windowsupdate.com:443", {}, "tunnel", cp.NOT_INSPECTED_BUILTIN),
        ("push.apple.com:443", {}, "tunnel", cp.NOT_INSPECTED_BUILTIN),
        ("push.apple.com:8443", {"extra": [8443]}, "inspect", None),
        ("online.mybank.example:443", {"operator": ["mybank.example"]}, "tunnel", cp.NOT_INSPECTED_OPERATOR),
        ("notapple.com:443", {}, "inspect", None),
        # names the bump cannot mint a certificate for: refused, never a raw tunnel
        ("bad_name.example:443", {}, "refuse", cp.REASON_NOT_INSPECTABLE),
        ("bad_name.example:443", {"inspection": OFF}, "tunnel", cp.NOT_INSPECTED_OFF),
        # inspection off
        ("example.com:443", {"inspection": OFF}, "tunnel", cp.NOT_INSPECTED_OFF),
        ("www.windowsupdate.com:443", {"inspection": OFF}, "tunnel", cp.NOT_INSPECTED_OFF),
        # garbage
        ("example.com:0", {}, "refuse", cp.REASON_PORT),
        ("example.com:99999", {}, "refuse", cp.REASON_PORT),
        ("", {}, "refuse", cp.REASON_BAD_TARGET),
    ],
)
def test_decision_table(target, kwargs, action, reason) -> None:
    d = decide(target, **kwargs)
    assert (d.action, d.reason) == (action, reason), d


def test_reason_texts_are_the_ruled_ones() -> None:
    assert cp.REASON_PORT == "port not allowed"
    assert cp.REASON_IP == "IP address destination"
    for label in (cp.NOT_INSPECTED_BUILTIN, cp.NOT_INSPECTED_OPERATOR, cp.NOT_INSPECTED_OFF, cp.NOT_INSPECTED_IP):
        assert label.startswith("not inspected (")


@pytest.mark.parametrize("raw,ok", [([443, 8443], True), ([1, 65535], True), ([0], False), ([65536], False),
                                    (["22"], False), ([True], False), ([22.0], False), ("8443", False)])
def test_port_list_validation(raw, ok) -> None:
    if ok:
        assert cp.validate_ports(raw) == sorted(set(raw))
    else:
        with pytest.raises(ValueError):
            cp.validate_ports(raw)


# ---- the classify route (the Wasm filter's /classify/fast and /classify for CONNECT)


def _client(monkeypatch, *, inspection=True):
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", inspection)
    monkeypatch.delenv("SWG_TLS_INSPECT_BYPASS", raising=False)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    return TestClient(app_main.app)


@pytest.fixture
def _no_override():
    yield
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


@pytest.mark.parametrize("path", ["/classify/fast", "/classify"])
def test_classify_refuses_a_port_and_an_ip_and_never_lets_the_filter_cache(monkeypatch, _no_override, path) -> None:
    with _client(monkeypatch) as client:
        port = client.post(path, json={"url": "https://github.com:22", "method": "CONNECT"}).json()
        ip = client.post(path, json={"url": "https://140.82.121.3:443", "method": "CONNECT"}).json()
        name = client.post(path, json={"url": "https://example.com:443", "method": "CONNECT"}).json()
    assert (port["verdict"], port["reason"], port["cacheable"]) == ("block", "port not allowed", False)
    assert (ip["verdict"], ip["reason"], ip["cacheable"]) == ("block", "IP address destination", False)
    assert "port not allowed" in port["block_html"]
    # An inspected CONNECT is not cached either: the sidecar decides per CONNECT whether to inspect.
    assert name["verdict"] == "allow" and name["cacheable"] is False and name["inspect"] is True


def test_classify_allow_listed_ip_is_inspected_or_tunnelled(monkeypatch, _no_override) -> None:
    tenant = "global"   # test_classify_branches._identity()

    async def _seed():
        await database_mod.redis_client.sadd(get_tenant_key("swg:whitelist", tenant_id=tenant), "104.20.26.136")

    with _client(monkeypatch) as client:
        client.portal.call(_seed)
        on = client.post("/classify/fast", json={"url": "https://104.20.26.136:443", "method": "CONNECT"}).json()
    assert on["verdict"] == "allow" and on["inspect"] is True, on
    with _client(monkeypatch, inspection=False) as client:
        client.portal.call(_seed)
        off = client.post("/classify/fast", json={"url": "https://104.20.26.136:443", "method": "CONNECT"}).json()
    assert off["verdict"] == "allow" and off["inspect"] is False, off


def test_classify_ip_on_the_block_list_is_refused_even_when_allow_listed(monkeypatch, _no_override) -> None:
    tenant = "global"   # test_classify_branches._identity()

    async def _seed():
        await database_mod.redis_client.sadd(get_tenant_key("swg:whitelist", tenant_id=tenant), "104.20.26.136")
        await database_mod.redis_client.sadd(get_tenant_key("swg:blocklist", tenant_id=tenant), "104.20.26.136")

    with _client(monkeypatch) as client:
        client.portal.call(_seed)
        r = client.post("/classify/fast", json={"url": "https://104.20.26.136:443", "method": "CONNECT"}).json()
    assert (r["verdict"], r["reason"]) == ("block", "blocked IP address")


def test_plain_http_to_an_ip_follows_the_connect_rule_for_ip_literals(monkeypatch, _no_override) -> None:
    """W2-B1 (review P3-4) replaces ruling 4: absolute-form GET http://<ip>/ is refused unless the IP is
    allow-listed, and an IP on the block list is refused (more cases in test_connect_policy_w2b.py)."""
    tenant = "global"   # test_classify_branches._identity()

    async def _seed():
        await database_mod.redis_client.sadd(get_tenant_key("swg:blocklist", tenant_id=tenant), "198.51.100.7")

    with _client(monkeypatch) as client:
        client.portal.call(_seed)
        blocked = client.post("/classify", json={"url": "http://198.51.100.7/", "method": "GET"}).json()
        other = client.post("/classify", json={"url": "http://198.51.100.8/", "method": "GET"}).json()
    assert blocked["verdict"] == "block"
    assert (other["verdict"], other.get("reason")) == ("block", "IP address destination")


def test_extra_ports_from_the_policy_store(monkeypatch, _no_override) -> None:
    async def _seed():
        await database_mod.redis_client.sadd(cp.PORTS_KEY, "8443")

    with _client(monkeypatch) as client:
        before = client.post("/classify/fast", json={"url": "https://site.test:8443", "method": "CONNECT"}).json()
        client.portal.call(_seed)
        after = client.post("/classify/fast", json={"url": "https://site.test:8443", "method": "CONNECT"}).json()
    assert before["reason"] == "port not allowed"
    assert after["verdict"] == "allow" and after["inspect"] is True


# ---- the Activity log: each CONNECT decision appears once, with its reason. The classify route writes the
#      row for refusals and for allowed uninspected / IP tunnels (the Wasm filter's tunnel audit drops hosts
#      with more than two labels: every IP literal, push.apple.com); the tunnel audit writes the rest.


@pytest.mark.parametrize(
    "url,inspection,verdict,reason",
    [
        ("https://github.com:22", True, "block", "port not allowed"),
        ("https://140.82.121.3:443", True, "block", "IP address destination"),
        ("https://push.apple.com:443", True, "allow", "not inspected (built-in never-inspect list)"),
        ("https://example.com:443", False, "allow", "not inspected (TLS inspection off)"),
    ],
)
def test_classify_writes_the_activity_row_with_the_reason(monkeypatch, _no_override, url, inspection, verdict,
                                                          reason) -> None:
    from sidecar.app import classifier_routes

    rows = []

    async def _log(**kw):
        rows.append(kw)

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", _log)
    with _client(monkeypatch, inspection=inspection) as client:
        r = client.post("/classify/fast", json={"url": url, "method": "CONNECT"}).json()
    assert r["verdict"] == verdict
    mine = [(x["verdict"], x["reason"]) for x in rows if x.get("reason") == reason]
    assert mine == [(verdict, reason)], rows


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url,inspection,verdict",
    [
        ("https://github.com:22", True, "block"),
        ("https://140.82.121.3:443", True, "block"),
        ("https://push.apple.com:443", True, "allow"),
        ("https://example.com:443", False, "allow"),
    ],
)
async def test_tunnel_audit_does_not_log_twice(monkeypatch, url, inspection, verdict) -> None:
    from sidecar.app import traffic_scoring

    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", inspection)
    monkeypatch.delenv("SWG_TLS_INSPECT_BYPASS", raising=False)
    rows = []

    async def _log(**kw):
        rows.append(kw)

    monkeypatch.setattr(traffic_scoring, "log_and_update_wildcard", _log)
    await traffic_scoring.log_connect_tunnel_audit(url=url, verdict=verdict, ja3_hash=None, user_id="u",
                                                   client_ip="10.0.0.9", channel="web", tenant_id="global")
    assert rows == []


# ---- admin API (no UI in this task; no CLI policy verb in W2-A's files)


def _admin(monkeypatch, tmp_path):
    from sidecar.tests.test_admin_routes_coverage import _audit_setup
    from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    return _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id="global")


def test_admin_connect_ports_get_put(monkeypatch, tmp_path) -> None:
    tok = _admin(monkeypatch, tmp_path)
    h = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        g0 = client.get("/admin/network/connect-ports", headers=h).json()
        p = client.put("/admin/network/connect-ports", json={"ports": [8443, 993, 8443]}, headers=h)
        g1 = client.get("/admin/network/connect-ports", headers=h).json()
        bad = client.put("/admin/network/connect-ports", json={"ports": [0]}, headers=h)
        bad2 = client.put("/admin/network/connect-ports", json={"ports": ["22"]}, headers=h)
        clear = client.put("/admin/network/connect-ports", json={"ports": []}, headers=h).json()
    assert g0 == {"always": [443], "ports": []}
    assert p.status_code == 200 and p.json() == {"always": [443], "ports": [993, 8443]}
    assert g1 == {"always": [443], "ports": [993, 8443]}
    assert bad.status_code == 422 and bad2.status_code == 422
    assert clear == {"always": [443], "ports": []}


def test_admin_connect_ports_need_admin(monkeypatch, tmp_path) -> None:
    from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], tenant_id="global")
    with TestClient(app_main.app) as client:
        r = client.put("/admin/network/connect-ports", json={"ports": [8443]},
                       headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_decision_module_is_stdlib_only() -> None:
    """The live test's fake sidecar runs the same decision code; it must load without the sidecar's deps."""
    import ast
    from pathlib import Path

    tree = ast.parse(Path(cp.__file__).read_text(encoding="utf-8"))
    top = {n.names[0].name.split(".")[0] for n in tree.body if isinstance(n, ast.Import)}
    top |= {n.module.split(".")[0] for n in tree.body if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
    assert top <= {"__future__", "functools", "ipaddress", "logging", "re", "dataclasses", "typing", "urllib",
                   "json"}, top
    json.dumps({})
