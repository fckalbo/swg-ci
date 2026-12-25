"""W8C-2: per-admin dashboard store, catalog and health strip per role (spec §4, §5.1-§5.2 items 1-4).

Small app (the two routers only) with the admin identity overridden, in-memory Mongo fakes,
module and licence switches patched: no Mongo, Redis or full lifespan.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.dashboard import registry as reg
from sidecar.app.dashboard import routes as dash_routes


# --------------------------------------------------------------------------- fakes


class _Coll:
    """Minimal Motor-like collection keyed on one field."""

    def __init__(self, key: str = "_id") -> None:
        self.key = key
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(self, flt: dict[str, Any]):
        doc = self.docs.get(flt.get(self.key))
        return dict(doc) if doc is not None else None

    async def replace_one(self, flt: dict[str, Any], doc: dict[str, Any], upsert: bool = False):
        k = flt[self.key]
        self.docs[k] = {**doc, self.key: k}

    async def update_one(self, flt: dict[str, Any], upd: dict[str, Any], upsert: bool = False):
        k = flt[self.key]
        cur = dict(self.docs.get(k) or {})
        cur.update(upd.get("$set") or {})
        cur[self.key] = k
        self.docs[k] = cur

    async def delete_one(self, flt: dict[str, Any]):
        self.docs.pop(flt.get(self.key), None)


class _Audit:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch):
    layouts, defaults = _Coll(), _Coll()
    audit = _Audit()
    state = {"modules_off": set(), "licence_off": set()}

    monkeypatch.setattr(dash_routes, "_layouts", lambda: layouts)
    monkeypatch.setattr(dash_routes, "_defaults", lambda: defaults)
    monkeypatch.setattr(dash_routes, "module_enabled", lambda mod: mod not in state["modules_off"])

    async def _lic():
        return lambda feature: feature not in state["licence_off"]

    monkeypatch.setattr(dash_routes, "_licence_check", _lic)

    async def _append(coll, *, meta_coll, user_id, tenant_id, action, details):
        audit.rows.append({"user_id": user_id, "action": action, "details": details})
        return {}

    monkeypatch.setattr(dash_routes, "append_admin_audit_entry", _append)
    monkeypatch.setattr(database_mod, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", object(), raising=False)
    return {"layouts": layouts, "defaults": defaults, "audit": audit, "state": state}


def _client(roles: list[str], user_id: str = "alice") -> TestClient:
    principal = Identity(tenant_id="global", user_id=user_id, claims={}, roles=roles)
    app = FastAPI()
    app.include_router(dash_routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: principal
    return TestClient(app)


def _ids(view: dict[str, Any]) -> list[str]:
    dash = next(d for d in view["dashboards"] if d["id"] == view["active"])
    return [w["id"] for w in dash["widgets"]]


def _layout(*ids: str, size: str | None = None, dash_id: str = "main") -> dict[str, Any]:
    widgets = []
    for i, wid in enumerate(ids):
        entry = reg.widget(wid)
        widgets.append({"id": wid, "size": size or (entry or {}).get("defaultSize", "S"), "order": i})
    return {"active": dash_id, "dashboards": [{"id": dash_id, "name": "Mine", "widgets": widgets}]}


# --------------------------------------------------------------------------- 3. GET / role defaults


def test_role_default_for_admin(env) -> None:
    r = _client(["admin"]).get("/api/user/dashboard")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "role"
    # Literal expected list (not read from reg.ROLE_DEFAULTS): a widget leaking into the defaults must fail.
    assert _ids(body) == [
        "alerts.open", "kpi.requests", "trend.traffic", "health.strip",
        "gauge.fleet", "gauge.licence", "certs.expiry", "top.blockedSites",
        "errors.runtime", "probe.latency", "rbi.sessions", "dns.status", "siem.export",
        "cases.open", "dlp.flags", "top.users", "services.detail", "system.version",
        "system.resources", "audit.changes", "audit.evidence", "admins.roles",
    ]


def test_role_default_for_soc_analyst(env) -> None:
    # W8C-4 round 2: the SOC role view's tiles are carried (top.users is measured via top-subjects,
    # the scoped inbox is console); no gap tile is left in any role default.
    body = _client(["soc_analyst"]).get("/api/user/dashboard").json()
    widgets = {w["id"]: w for w in body["dashboards"][0]["widgets"]}
    assert list(widgets) == ["dlp.flags", "cases.open", "top.users", "rbi.sessions", "alerts.open", "health.strip"]
    assert widgets["top.users"]["state"] == "available"
    assert widgets["dlp.flags"]["state"] == "available"
    assert all(w["state"] != "not-measured" for w in widgets.values())


def test_role_default_for_helpdesk(env) -> None:
    body = _client(["helpdesk"]).get("/api/user/dashboard").json()
    # W10 A12 / plan §4.10 item 3: the helpdesk default no longer has Access requests (appeals.pending).
    # D10 keeps three widgets: alerts.open takes the freed place (CTO ruling W8 PARITY).
    assert _ids(body) == ["gauge.fleet", "alerts.open", "health.strip"]
    assert "appeals.pending" not in _ids(body)
    assert len(body["dashboards"][0]["widgets"]) == 3


def test_mine_over_company_over_role(env) -> None:
    sa = _client(["superadmin"], user_id="root")
    r = sa.put("/api/admin/dashboard/defaults/auditor", json=_layout("kpi.requests", "certs.expiry"))
    assert r.status_code == 200, r.text
    aud = _client(["auditor"])
    body = aud.get("/api/user/dashboard").json()
    assert body["source"] == "company"
    assert _ids(body) == ["kpi.requests", "certs.expiry"]
    put = aud.put("/api/user/dashboard", json=_layout("gauge.licence"))
    assert put.status_code == 200, put.text
    body = aud.get("/api/user/dashboard").json()
    assert body["source"] == "mine" and _ids(body) == ["gauge.licence"]
    d = aud.delete("/api/user/dashboard")
    assert d.status_code == 200
    assert d.json()["source"] == "company"
    assert "alice" not in env["layouts"].docs


def test_filtered_on_read_after_role_downgrade(env) -> None:
    # Saved while soc_analyst; the person is now auditor only: RBI sessions are admin_or_soc.
    env["layouts"].docs["alice"] = {
        "_id": "alice",
        "version": 1,
        "active": "main",
        **{k: v for k, v in _layout("rbi.sessions", "dlp.flags", "cases.open").items() if k != "active"},
    }
    body = _client(["auditor"]).get("/api/user/dashboard").json()
    assert body["source"] == "mine"
    assert _ids(body) == ["dlp.flags", "cases.open"]


def test_filtered_on_read_licence_and_module(env) -> None:
    env["layouts"].docs["alice"] = {"_id": "alice", "version": 1, **_layout("dlp.flags", "cases.open", "kpi.requests")}
    env["state"]["licence_off"].add("dlp_scanning")
    env["state"]["modules_off"].add("onestory")
    body = _client(["admin"]).get("/api/user/dashboard").json()
    widgets = {w["id"]: w for w in body["dashboards"][0]["widgets"]}
    assert list(widgets) == ["dlp.flags", "kpi.requests"]
    assert widgets["dlp.flags"]["state"] == "licence-needed"
    assert widgets["kpi.requests"]["state"] == "available"


def test_dashboard_refuses_anonymous_and_non_console(env) -> None:
    assert _client(["admin"], user_id="anonymous").get("/api/user/dashboard").status_code == 403
    assert _client(["admin"], user_id="").put("/api/user/dashboard", json=_layout("kpi.requests")).status_code == 403
    assert _client(["viewer"]).get("/api/user/dashboard").status_code == 403
    assert _client(["viewer"]).get("/api/user/dashboard/catalog").status_code == 403


# --------------------------------------------------------------------------- 3. PUT validation


def _refused(r) -> dict[str, str]:
    assert r.status_code == 422, r.text
    return {w["id"]: w["reason"] for w in r.json()["detail"]["widgets"]}


def test_put_unknown_id_422(env) -> None:
    assert _refused(_client(["admin"]).put("/api/user/dashboard", json=_layout("kpi.nope"))) == {"kpi.nope": "unknown"}
    assert env["layouts"].docs == {}


def test_put_forbidden_for_role_422(env) -> None:
    r = _client(["helpdesk"]).put("/api/user/dashboard", json=_layout("gauge.fleet", "kpi.requests"))
    assert _refused(r) == {"kpi.requests": "forbidden"}
    r = _client(["auditor"]).put("/api/user/dashboard", json=_layout("rbi.sessions"))
    assert _refused(r) == {"rbi.sessions": "forbidden"}
    assert env["layouts"].docs == {}


def test_put_module_off_and_not_measured_422(env) -> None:
    env["state"]["modules_off"].add("rbi")
    r = _client(["admin"]).put("/api/user/dashboard", json=_layout("rbi.sessions", "trend.latency"))
    assert _refused(r) == {"rbi.sessions": "module_off", "trend.latency": "not_measured"}


def test_put_licence_needed_new_widget_422_but_kept_one_tolerated(env) -> None:
    env["state"]["licence_off"].add("dlp_scanning")
    c = _client(["auditor"])
    assert _refused(c.put("/api/user/dashboard", json=_layout("dlp.flags"))) == {"dlp.flags": "licence_needed"}
    # A widget already on the effective layout (e.g. saved before the licence lapsed) may stay.
    env["layouts"].docs["alice"] = {"_id": "alice", "version": 1, **_layout("dlp.flags", "kpi.requests")}
    r = c.put("/api/user/dashboard", json=_layout("kpi.requests", "dlp.flags"))
    assert r.status_code == 200, r.text


def test_put_soc_default_and_not_measured_refused(env) -> None:
    # Saving the SOC role default as-is (reordered) is accepted: top.users is measured now.
    r = _client(["soc_analyst"]).put(
        "/api/user/dashboard", json=_layout("health.strip", "top.users", "dlp.flags")
    )
    assert r.status_code == 200, r.text
    # A not-measured widget is offered to no one.
    r = _client(["admin"]).put("/api/user/dashboard", json=_layout("trend.latency"))
    assert _refused(r) == {"trend.latency": "not_measured"}


def test_put_bad_size_422(env) -> None:
    r = _client(["admin"]).put("/api/user/dashboard", json=_layout("certs.expiry", size="L"))
    assert _refused(r) == {"certs.expiry": "size"}


def test_put_ids_only_never_data(env) -> None:
    body = _layout("kpi.requests")
    body["dashboards"][0]["widgets"][0]["data"] = {"allowed": 123}
    assert _client(["admin"]).put("/api/user/dashboard", json=body).status_code == 422
    body = _layout("kpi.requests")
    body["cached"] = [1, 2, 3]
    assert _client(["admin"]).put("/api/user/dashboard", json=body).status_code == 422
    assert env["layouts"].docs == {}


def test_put_limits(env) -> None:
    c = _client(["admin"])
    four = {
        "active": "d0",
        "dashboards": [{"id": f"d{i}", "name": f"D{i}", "widgets": []} for i in range(4)],
    }
    assert c.put("/api/user/dashboard", json=four).status_code == 422
    many = {
        "active": "main",
        "dashboards": [{
            "id": "main",
            "name": "Big",
            "widgets": [{"id": "kpi.requests", "size": "S", "order": i} for i in range(25)],
        }],
    }
    assert c.put("/api/user/dashboard", json=many).status_code == 422
    big = _layout("kpi.requests")
    big["dashboards"][0]["name"] = "x" * 20000
    r = c.put("/api/user/dashboard", content=json.dumps(big), headers={"content-type": "application/json"})
    assert r.status_code == 413
    bad_active = _layout("kpi.requests")
    bad_active["active"] = "other"
    assert c.put("/api/user/dashboard", json=bad_active).status_code == 422
    assert env["layouts"].docs == {}


def test_put_three_dashboards_ok(env) -> None:
    body = {
        "active": "d1",
        "dashboards": [
            {"id": f"d{i}", "name": f"D{i}", "widgets": [{"id": "kpi.requests", "size": "S", "order": 0}]}
            for i in range(3)
        ],
    }
    r = _client(["admin"]).put("/api/user/dashboard", json=body)
    assert r.status_code == 200, r.text
    stored = env["layouts"].docs["alice"]
    assert stored["active"] == "d1" and len(stored["dashboards"]) == 3
    assert set(stored) <= {"_id", "version", "active", "dashboards", "updated_at"}


# --------------------------------------------------------------------------- catalog (R10, R14)


_CATALOG_KEYS = {"id", "kind", "group", "sizes", "defaultSize", "href", "source", "preview", "licence", "licence_needed"}


def _catalog(roles: list[str]) -> dict[str, dict[str, Any]]:
    r = _client(roles).get("/api/user/dashboard/catalog")
    assert r.status_code == 200, r.text
    return {w["id"]: w for w in r.json()["widgets"]}


def test_catalog_auditor_lists_data_leaks_and_cases_r10(env) -> None:
    cat = _catalog(["auditor"])
    # The auditor passes soc_reader today (rbac.py): the catalog must say so, not hide it.
    assert "dlp.flags" in cat and "cases.open" in cat
    assert "rbi.sessions" not in cat  # admin_or_soc
    assert "gauge.fleet" in cat  # endpoint_reader passes auditor


def test_catalog_helpdesk_and_soc(env) -> None:
    # alerts.open: GET /admin/notifications/inbox is require_role("console"), scoped per role (W8C-1).
    # probe.latency and health.strip are session-gated (any console role); top.users is soc_reader (W8C-4 r2).
    assert set(_catalog(["helpdesk"])) == {
        "gauge.fleet", "appeals.pending", "alerts.open", "health.strip", "probe.latency",
    }
    soc = set(_catalog(["soc_analyst"]))
    assert soc == {
        "dlp.flags", "cases.open", "rbi.sessions", "alerts.open", "health.strip", "top.users", "probe.latency",
    }


def test_catalog_never_offers_not_measured(env) -> None:
    cat = _catalog(["superadmin"])
    for w in reg.WIDGETS:
        if w["notMeasured"]:
            assert w["id"] not in cat
    assert {"trend.latency", "top.apps"}.isdisjoint(cat)
    assert "top.users" in cat


def test_catalog_licence_needed_and_module_off(env) -> None:
    env["state"]["licence_off"].add("dlp_scanning")
    env["state"]["modules_off"].add("rbi")
    cat = _catalog(["admin"])
    assert cat["dlp.flags"]["licence_needed"] is True and cat["dlp.flags"]["licence"] == "dlp_scanning"
    assert cat["kpi.requests"]["licence_needed"] is False
    assert "rbi.sessions" not in cat


def test_catalog_previews_are_static_no_data_r14(env) -> None:
    for w in _catalog(["superadmin"]).values():
        assert w["preview"] == "static"
        assert set(w) <= _CATALOG_KEYS, set(w) - _CATALOG_KEYS


# --------------------------------------------------------------------------- health strip (R11)


def _strip(roles: list[str]) -> dict[str, dict[str, Any]]:
    body = _client(roles).get("/api/user/dashboard").json()
    return {i["id"]: i for i in body["health_strip"]}


def test_health_strip_helpdesk_session_reads_only(env) -> None:
    strip = _strip(["helpdesk"])
    assert set(strip) == {"gateways", "ai_check", "upstream", "db_replica"}
    assert strip["upstream"]["state"] == "available"  # system-health carries the probe answer
    assert strip["db_replica"]["state"] == "not-measured"


def test_health_strip_auditor_no_rbi(env) -> None:
    strip = _strip(["auditor"])
    assert "safe_browser" not in strip and "directory" not in strip
    assert "ai_check_time" in strip and "certificates" in strip


def test_health_strip_soc_no_ai_time(env) -> None:
    strip = _strip(["soc_analyst"])
    assert "safe_browser" in strip
    assert "ai_check_time" not in strip and "certificates" not in strip


def test_health_strip_admin_all_and_module_off(env) -> None:
    assert set(_strip(["admin"])) == {i["id"] for i in reg.HEALTH_ITEMS}
    env["state"]["modules_off"].add("rbi")
    assert "safe_browser" not in _strip(["admin"])


# --------------------------------------------------------------------------- company defaults


def test_defaults_superadmin_only_and_audited(env) -> None:
    body = _layout("gauge.fleet", "health.strip")
    assert _client(["admin"]).put("/api/admin/dashboard/defaults/helpdesk", json=body).status_code == 403
    r = _client(["superadmin"], user_id="root").put("/api/admin/dashboard/defaults/helpdesk", json=body)
    assert r.status_code == 200, r.text
    assert env["defaults"].docs["helpdesk"]["dashboards"][0]["widgets"][0]["id"] == "gauge.fleet"
    rows = env["audit"].rows
    assert len(rows) == 1 and rows[0]["action"] == "dashboard.default.set"
    assert rows[0]["user_id"] == "root" and rows[0]["details"]["role"] == "helpdesk"


def test_defaults_validated_against_target_role(env) -> None:
    sa = _client(["superadmin"], user_id="root")
    r = sa.put("/api/admin/dashboard/defaults/helpdesk", json=_layout("kpi.requests"))
    assert _refused(r) == {"kpi.requests": "forbidden"}
    assert sa.put("/api/admin/dashboard/defaults/viewer", json=_layout("kpi.requests")).status_code == 404
    assert env["defaults"].docs == {} and env["audit"].rows == []
