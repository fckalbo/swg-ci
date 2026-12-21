"""W8C-2 item 2 + R10/R11: the widget registry is one truth on both sides and matches the real gates.

1. Parity: ``sidecar/app/dashboard/registry.py`` equals the JSON block of
   ``admin-ui/src/features/dashboard/registry.js`` (ids, gate, module, licence, sizes, notMeasured,
   health items, role defaults).
2. Server truth: every widget / health item that is offered names a GET route that exists in the
   app, and the route's own ``require_role`` / ``require_module`` / ``require_feature`` are the
   registry's ``gate`` / ``module`` / ``licence``. So the catalog and the health strip can never
   offer a role something the server refuses it, nor hide something the server gives it.
3. Role defaults only hold widgets that role can read (gap tiles only where listed).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute

from sidecar.app.auth import Identity
from sidecar.app.dashboard import registry as reg
from sidecar.app.rbac import principal_has_required_role

REPO = Path(__file__).resolve().parents[2]
JS = REPO / "admin-ui" / "src" / "features" / "dashboard" / "registry.js"


def _js_registry() -> dict[str, Any]:
    text = JS.read_text(encoding="utf-8")
    m = re.search(r"/\* registry-json:begin \*/(.*?)/\* registry-json:end \*/", text, re.S)
    assert m, "registry.js must keep its data between the registry-json markers"
    return json.loads(m.group(1))


def test_js_and_python_registries_are_equal() -> None:
    js = _js_registry()
    assert js["widgets"] == reg.WIDGETS
    assert js["healthItems"] == reg.HEALTH_ITEMS
    assert js["roleDefaults"] == reg.ROLE_DEFAULTS
    assert js["roleDefaultGaps"] == reg.ROLE_DEFAULT_GAPS
    assert js["roleOrder"] == list(reg.ROLE_ORDER)
    assert js["limits"] == {
        "maxDashboards": reg.MAX_DASHBOARDS,
        "maxWidgetsPerDashboard": reg.MAX_WIDGETS_PER_DASHBOARD,
        "maxBodyBytes": reg.MAX_BODY_BYTES,
    }


def test_registry_entries_are_well_formed() -> None:
    ids = [w["id"] for w in reg.WIDGETS]
    assert len(ids) == len(set(ids))
    for w in reg.WIDGETS:
        assert w["sizes"] and set(w["sizes"]) <= set(reg.SIZES)
        assert w["defaultSize"] in w["sizes"]
        assert w["preview"] == "static"  # R14
        assert w["route"] or w["notMeasured"], w["id"]
        assert w["href"].startswith("/")
    hids = [h["id"] for h in reg.HEALTH_ITEMS]
    assert len(hids) == len(set(hids))


def test_role_defaults_only_hold_widgets_the_role_can_read() -> None:
    assert set(reg.ROLE_DEFAULTS) == set(reg.ROLE_ORDER)
    for role, items in reg.ROLE_DEFAULTS.items():
        p = Identity(tenant_id="global", user_id="x", claims={}, roles=[role])
        for wid, size in items:
            w = reg.widget(wid)
            assert w is not None, wid
            assert size in w["sizes"], (role, wid)
            if w["gate"] != "session":
                assert principal_has_required_role(p, w["gate"]), (role, wid)
            if w["notMeasured"]:
                assert wid in reg.ROLE_DEFAULT_GAPS.get(role, []), (role, wid)


# --------------------------------------------------------------------------- server truth


def _gates(dep, out: dict[str, set[str]]) -> None:
    call = dep.call
    q = getattr(call, "__qualname__", "") or ""
    code = getattr(call, "__code__", None)
    cells = getattr(call, "__closure__", None) or ()
    vals = dict(zip(code.co_freevars if code else (), [c.cell_contents for c in cells]))
    if q.startswith("require_role.") and "required_role" in vals:
        out["role"].add(vals["required_role"])
    elif q.startswith("require_feature.") and "feature" in vals:
        out["licence"].add(getattr(vals["feature"], "value", str(vals["feature"])))
    elif q.startswith("require_module.") and "module_id" in vals:
        out["module"].add(vals["module_id"])
    if q == "get_admin_identity":
        out["session"].add("yes")
    for d in dep.dependencies:
        _gates(d, out)


@pytest.fixture(scope="module")
def app_routes() -> dict[tuple[str, str], dict[str, set[str]]]:
    from sidecar.app import main as app_main

    def _iter():
        # FastAPI 0.139 keeps include_router results as lazy _IncludedRouter entries
        # (same walk as test_pilot_routes_8001_inventory.py).
        for route in app_main.app.routes:
            if isinstance(route, APIRoute):
                yield route.path, set(route.methods or ()), route.dependant
            elif hasattr(route, "effective_route_contexts"):
                for ctx in route.effective_route_contexts():
                    if isinstance(ctx.original_route, APIRoute):
                        yield ctx.path, set(ctx.methods or ()), ctx.dependant

    table: dict[tuple[str, str], dict[str, set[str]]] = {}
    for path, methods, dependant in _iter():
        out: dict[str, set[str]] = {"role": set(), "licence": set(), "module": set(), "session": set()}
        _gates(dependant, out)
        for method in methods:
            table[(method, path)] = out
    return table


def _offered(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [i for i in items if i.get("route") and not i.get("notMeasured")]


def _chart_gate(path: str) -> str | None:
    """``/api/dashboard/trends/<chart>``: the route is ``console``; the chart's own gate is checked in the
    handler (dashboard_trends.CHARTS). Returns that gate, or None for any other path."""
    prefix = "/api/dashboard/trends/"
    if not path.startswith(prefix) or path == prefix + "meta":
        return None
    from sidecar.app.dashboard_trends import CHARTS

    spec = CHARTS.get(path[len(prefix):])
    assert spec is not None, f"{path}: not a named W8C-3 chart"
    return spec.gate


@pytest.mark.parametrize("item", _offered(reg.WIDGETS) + _offered(reg.HEALTH_ITEMS), ids=lambda i: i["id"])
def test_offered_route_matches_real_gate(app_routes, item: dict[str, Any]) -> None:
    method, path = item["route"].split(" ", 1)
    chart_gate = _chart_gate(path)
    if chart_gate is not None:
        got = app_routes.get((method, "/api/dashboard/trends/{chart}"))
        assert got is not None, "trends/{chart} is not a route of the app"
        assert got["role"] == {"console"}, (item["id"], got["role"])
        assert chart_gate == item["gate"], (item["id"], chart_gate)
        assert not got["module"] and not got["licence"] and not item.get("module") and not item.get("licence")
        return
    got = app_routes.get((method, path))
    assert got is not None, f"{item['id']}: {item['route']} is not a route of the app"
    if item["gate"] == "session":
        assert got["session"] and got["role"] <= {"console"}, (item["id"], got)
    else:
        assert got["role"] == {item["gate"]}, (item["id"], got["role"])
    assert got["module"] == ({item["module"]} if item.get("module") else set()), (item["id"], got["module"])
    lic = item.get("licence")
    assert got["licence"] == ({lic} if lic else set()), (item["id"], got["licence"])


def test_dashboard_routes_are_mounted(app_routes) -> None:
    for key in [
        ("GET", "/api/user/dashboard"),
        ("PUT", "/api/user/dashboard"),
        ("DELETE", "/api/user/dashboard"),
        ("GET", "/api/user/dashboard/catalog"),
        ("PUT", "/api/admin/dashboard/defaults/{role}"),
    ]:
        assert key in app_routes, key
    assert app_routes[("PUT", "/api/admin/dashboard/defaults/{role}")]["role"] == {"superadmin"}
    assert app_routes[("GET", "/api/user/dashboard")]["role"] == {"console"}
    assert app_routes[("GET", "/api/user/preferences")]["role"] == {"console"}
