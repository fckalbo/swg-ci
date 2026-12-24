"""W6F-P4: console cites into the sidecar point at the endpoint they name, with the gate it really has.

admin-ui keeps ``<file>.py:N`` cites beside its role gates (Overview panels, shell surfaces, System nav and routes,
Health, the soc honesty tests, role-view tiles). Lines move; cites that were not checked drifted (metrics_api.py
2114, 1248, 984, 907 and 675; admin.py 1195 for the audit trail), and gate labels went stale after W4-H
(``appeals_read`` and ``activity_read``, not ``auditor`` and ``soc_reader``). This test reads each cite into
``metrics_api.py``, ``admin.py``, ``admin_appeals.py``, ``selftest/routes.py``, ``user_prefs.py`` and
``notifications/routes.py``, works out which route it names from the text around it, and requires N to be:

- ``metrics_api.py``: the handler's ``def`` line (round 1);
- ``user_prefs.py`` and ``notifications/routes.py`` (W6F-P4 r3, review P4): the handler's ``@router`` line or its
  ``def`` line (the release line cites both: ``notifications/routes.py:43`` the decorator, ``user_prefs.py:92`` the def);
- the other files: the line that holds the handler's gate (its ``Depends(...)``; the ``def`` line when it is there),
  except a role-view tile's ``cite:`` row, which names the ``def`` (tileApiMapping.test.js).

A cite into any other ``notifications/*.py`` module (e.g. ``inbox.py``, the body a route returns) must land on a
``return`` statement or a ``def`` line of that module.

Where the context also names a gate (a row's ``gate:``, ``require_role("x")`` before the cite, or a role name right
after it), it must be the handler's. A cite whose route cannot be read from its context fails: a check that cannot
verify must not pass.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADMIN_SRC = ROOT / "admin-ui" / "src"
SIDECAR = ROOT / "sidecar" / "app"
TARGETS = ("metrics_api.py", "admin.py", "admin_appeals.py", "selftest/routes.py", "user_prefs.py",
           "notifications/routes.py")
DEF_LINE_TARGETS = {"metrics_api.py"}  # the others: the gate line
ROUTER_OR_DEF_TARGETS = {"user_prefs.py", "notifications/routes.py"}  # the @router line or the def line

# admin-ui files whose cites into TARGETS are checked here (by target).
CHECKED: dict[str, tuple[str, ...]] = {
    "app/overviewPanelAccess.js": TARGETS,
    "app/shellSurfaceAccess.js": TARGETS,
    "app/nav/system.js": TARGETS,
    "app/routes/system.jsx": TARGETS,
    "app/socHonestyNav.test.js": TARGETS,
    "app/socShellHonesty.test.jsx": TARGETS,
    "app/overviewPanelServerParity.test.js": TARGETS,
    "features/system/health/HealthPage.jsx": TARGETS,
    "features/system/systemPages.test.jsx": TARGETS,
    "features/role-views/catalog.js": ("metrics_api.py", "admin_appeals.py", "notifications/routes.py"),
    # W6F-P4 r3: the console-gate cites into user_prefs.py and notifications/routes.py (W8C).
    "app/AppLayout.jsx": TARGETS,
    "app/ThemeSync.jsx": TARGETS,
    "app/settingsConsoleGate.w8c.test.jsx": TARGETS,
    "features/role-views/RoleLandingPage.jsx": TARGETS,
    "features/system/alerts/NotificationBell.jsx": TARGETS,
    "features/system/alerts/alertsConsoleGate.test.jsx": TARGETS,
    "features/system/settings/SettingsHubPage.jsx": TARGETS,
    # W9 item 9: the self-test card reader and its test cite GET /admin/selftest/last.
    "features/system/lib/selfTestView.js": ("selftest/routes.py",),
    "features/system/health/w9HealthSelfTest.test.jsx": ("selftest/routes.py",),
}
# A role-view tile's `gate:` is the UI TileGate vocabulary (access.js), not a server name: its rows are checked for
# position only. A server gate named in text (require_role("x"), e.g. a notMeasured reason) is still checked.
NO_GATE_CHECK = {"features/role-views/catalog.js"}
# A role-view tile's `cite:` names the handler's def (tileApiMapping.test.js: def, @router or return), whatever the
# target; W8C wired technician.appeals to GET /admin/appeals at its def (admin_appeals.py:53).
ROW_DEF_FILES = {"features/role-views/catalog.js"}
# (file, target) cites that follow another convention, and why. Anything else uncovered fails.
ELSEWHERE: dict[tuple[str, str], str] = {
    **{("features/role-views/apiResponseFixtures.js", t): "responseCite names the return that builds the body"
       for t in TARGETS},
    ("features/role-views/catalog.js", "admin.py"): "role-view tiles cite the def or route line (tileApiMapping.test.js)",
}

CITE = re.compile(r"(?:(?<=\bsidecar/app/)|(?<![\w/.]))"
                  r"(metrics_api|admin_appeals|admin|selftest/routes|user_prefs|notifications/routes)\.py:(\d+)")
# Cites into the other notifications modules (no routes there): a return or a def line.
NOTIF_MODULE_CITE = re.compile(r"(?:(?<=\bsidecar/app/)|(?<![\w/.]))notifications/(?!routes\.py)(\w+)\.py:(\d+)")
ROUTE_FIELD = re.compile(r"route:\s*'([A-Z]+ /[^']+)'")
GATE_FIELD = re.compile(r"gate:\s*'([^']+)'")
# "GET /x", and "GET/PUT /x" (the first method: a cite names one handler).
ROUTE_LITERAL = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)(?:/(?:GET|POST|PUT|PATCH|DELETE))*\s+(/[\w/.{}-]+)")
PATH_TOKEN = re.compile(r"\S*\.py(?::[\d,-]+)?")
PANEL = re.compile(r"\bpanels\.(\w+)\b")
META = re.compile(r"\bconst meta = (OVERVIEW_PANEL_SERVER|SHELL_SURFACE_SERVER)\.(\w+)")
ROW = re.compile(r"(\w+):\s*\{\s*route:\s*'([A-Z]+ /[^']+)'")
REQUIRE_ROLE = re.compile(r"require_role\(\"(\w+)\"\)")


def _gate_of(fn: ast.AST) -> tuple[str, int] | None:
    """(gate, line) of the handler's one ``Depends(...)``: require_role("x") -> x, a dependency -> its name."""
    args = fn.args
    found = []
    for d in [*args.defaults, *(k for k in args.kw_defaults if k is not None)]:
        if not (isinstance(d, ast.Call) and getattr(d.func, "id", None) == "Depends" and d.args):
            continue
        g = d.args[0]
        if isinstance(g, ast.Name):
            found.append((g.id, d.lineno))
        elif isinstance(g, ast.Call):
            name = getattr(g.func, "id", None) or getattr(g.func, "attr", "?")
            arg = g.args[0].value if g.args and isinstance(g.args[0], ast.Constant) else ""
            found.append((arg if name == "require_role" else f"{name}({arg})", d.lineno))
    return found[0] if len(found) == 1 else None


def _handlers(target: str) -> dict[str, dict]:
    """``"GET /path"`` -> {def, name, gate, gate_line}, read from the APIRouter prefix and the decorators."""
    tree = ast.parse((SIDECAR / target).read_text(encoding="utf-8"))
    prefix = ""
    for node in tree.body:
        if (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "router" for t in node.targets)
                and isinstance(node.value, ast.Call)):
            for kw in node.value.keywords:
                if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                    prefix = kw.value.value
    out: dict[str, dict] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            method_path = None
            if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name) and dec.func.value.id == "router"
                    and dec.args and isinstance(dec.args[0], ast.Constant)):
                method_path = (dec.func.attr.upper(), dec.args[0].value)
            elif (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr == "system_health_route" and len(dec.args) == 2
                    and isinstance(dec.args[0], ast.Name) and dec.args[0].id == "router"
                    and isinstance(dec.args[1], ast.Constant)):
                # @stale_read.system_health_route(router, "/x") registers GET /x behind get_admin_identity
                # (stale_read.py, LABA-04); the handler keeps its own Depends(get_admin_identity) on the def line.
                method_path = ("GET", dec.args[1].value)
            if method_path:
                gate = _gate_of(node)
                # ast gives the line of the ``def`` keyword, not of the decorator.
                out[f"{method_path[0]} {prefix}{method_path[1]}"] = {
                    "def": node.lineno, "router_line": dec.lineno, "name": node.name,
                    "gate": gate[0] if gate else None, "gate_line": gate[1] if gate else None,
                }
    assert out, f"no @router handlers found in {target}"
    return out


def _rows(rel: str) -> dict[str, str]:
    return dict(ROW.findall((ADMIN_SRC / rel).read_text(encoding="utf-8")))


def _object_text(lines: list[str], i: int) -> str | None:
    """The ``{ ... }`` object literal (one level) around ``lines[i]``."""
    start = next((j for j in range(i - 1, -1, -1) if "{" in lines[j] or "}" in lines[j]), None)
    end = next((j for j in range(i + 1, len(lines)) if "{" in lines[j] or "}" in lines[j]), None)
    if start is None or end is None or "{" not in lines[start] or "}" not in lines[end]:
        return None
    return "\n".join(lines[start:end + 1])


def _named(lines: list[str], i: int, m: re.Match, ctx: dict, target: str) -> tuple[str | None, str | None]:
    """(route, gate the context names) for the cite ``m`` on ``lines[i]``; route None when it cannot be read."""
    line = lines[i]
    stated = REQUIRE_ROLE.findall(line[:m.start()])
    after = re.match(r"\s+(\w+)", line[m.end():])
    gate = stated[-1] if stated else (after.group(1) if after and after.group(1) in ctx["gate_words"] else None)
    if re.search(r"\bcite:", line):
        body = _object_text(lines, i)
        route = ROUTE_FIELD.search(body or "")
        row_gate = GATE_FIELD.search(body or "")
        return (route.group(1) if route else None), (row_gate.group(1) if row_gate else gate)
    for j in range(i, max(i - 4, -1), -1):
        meta = META.search(lines[j])
        if meta:
            return ctx[meta.group(1)].get(meta.group(2)), gate
    panel = PANEL.search(line)
    if panel:
        return ctx["OVERVIEW_PANEL_SERVER"].get(panel.group(1)), gate
    literal = [r for r in ROUTE_LITERAL.finditer(line) if r.start() < m.start()]
    if literal:
        return f"{literal[-1].group(1)} {literal[-1].group(2)}", gate
    # A comment inside an object literal that has its own ``route:`` (e.g. a role-view tile's api block).
    if line.lstrip().startswith(("//", "*", "/*", "{/*")):
        start = next((j for j in range(i - 1, -1, -1) if "{" in lines[j] or "}" in lines[j]), None)
        if start is not None and lines[start].rstrip().endswith("{"):
            route = ROUTE_FIELD.search(_object_text(lines, i) or "")
            if route:
                return route.group(1), gate
    handlers = ctx["handlers"][target]
    # A line naming one handler of the cited file by its function name (e.g. "get_preferences").
    named = {route for route, h in handlers.items() if re.search(r"\b" + re.escape(h["name"]) + r"\b", line)}
    if len(named) == 1:
        return named.pop(), gate
    # A comment naming a route of the cited file by its last path segment (e.g. "system-health", "Inbox"), file
    # paths and cites left out; a segment two routes share counts for the GET only.
    prose = PATH_TOKEN.sub(" ", line)
    hits = {route for route in handlers
            if re.search(r"(?<![\w-])" + re.escape(route.rsplit("/", 1)[-1]) + r"(?![\w-])", prose, re.I)}
    if len(hits) > 1:
        hits = {route for route in hits if route.startswith("GET ")}
    if len(hits) == 1:
        return hits.pop(), gate
    # The route literal of the line or two just above (a wrapped comment, an ``expect(meta.route)`` beside it).
    for j in (i - 1, i - 2):
        literal = list(ROUTE_LITERAL.finditer(lines[j])) if j >= 0 else []
        if literal:
            return f"{literal[-1].group(1)} {literal[-1].group(2)}", gate
    return None, gate


def test_console_cites_point_at_the_endpoint_and_its_gate() -> None:
    uncovered = []
    for p in sorted(ADMIN_SRC.rglob("*")):
        if p.suffix not in {".js", ".jsx"}:
            continue
        rel = str(p.relative_to(ADMIN_SRC))
        for target in {c.group(1) + ".py" for c in CITE.finditer(p.read_text(encoding="utf-8"))}:
            if target not in CHECKED.get(rel, ()) and (rel, target) not in ELSEWHERE:
                uncovered.append(f"{rel} -> {target}")
    assert uncovered == [], f"admin-ui files cite the sidecar but this test does not check them: {uncovered}"

    handlers = {t: _handlers(t) for t in TARGETS}
    # _handlers reads @stale_read.system_health_route as a GET behind get_admin_identity; hold it to that.
    stale = (SIDECAR / "stale_read.py").read_text(encoding="utf-8")
    assert "router.get(path)(route)" in stale and "Depends(get_admin_identity)" in stale, \
        "stale_read.system_health_route no longer registers GET behind get_admin_identity"
    assert handlers["metrics_api.py"].get("GET /api/dashboard/system-health", {}).get("gate") == "get_admin_identity"
    gate_words = {h["gate"] for hs in handlers.values() for h in hs.values() if h["gate"]}
    gate_words |= set(re.findall(r'required_role == "(\w+)"', (SIDECAR / "rbac.py").read_text(encoding="utf-8")))
    ctx = {
        "OVERVIEW_PANEL_SERVER": _rows("app/overviewPanelAccess.js"),
        "SHELL_SURFACE_SERVER": _rows("app/shellSurfaceAccess.js"),
        "handlers": handlers,
        "gate_words": gate_words,
    }
    assert {"appeals", "latestBlocks", "systemHealth"} <= set(ctx["OVERVIEW_PANEL_SERVER"]), ctx
    assert {"healthSelfTest", "healthAuditTrail"} <= set(ctx["SHELL_SURFACE_SERVER"]), ctx
    assert {"auditor", "appeals_read", "activity_read", "soc_reader"} <= gate_words, gate_words

    checked = dict.fromkeys(TARGETS, 0)
    offenders: list[str] = []
    for rel, targets in CHECKED.items():
        lines = (ADMIN_SRC / rel).read_text(encoding="utf-8").splitlines()
        found_in_file = 0
        for i, line in enumerate(lines):
            for m in CITE.finditer(line):
                target, n = m.group(1) + ".py", int(m.group(2))
                if target not in targets:
                    continue
                found_in_file += 1
                checked[target] += 1
                where = f"admin-ui/src/{rel}:{i + 1}"
                route, gate = _named(lines, i, m, ctx, target)
                if route is None:
                    offenders.append(f"{where}: cannot tell which endpoint {target}:{n} names")
                    continue
                h = handlers[target].get(route)
                if h is None:
                    offenders.append(f"{where}: names {route}, which {target} does not serve")
                    continue
                by_def = target in DEF_LINE_TARGETS or (rel in ROW_DEF_FILES and re.search(r"\bcite:", line))
                if target in ROUTER_OR_DEF_TARGETS:
                    if n not in (h["router_line"], h["def"]):
                        offenders.append(f"{where}: {target}:{n} for {route}; {h['name']}'s @router line is "
                                         f"{h['router_line']} and its def line {h['def']}")
                else:
                    what = "def" if by_def else "gate"
                    want = h["def"] if by_def else h["gate_line"]
                    if want is None or n != want:
                        offenders.append(f"{where}: {target}:{n} for {route}; {h['name']}'s {what} line is {want}")
                row_gate = re.search(r"\bcite:", line) is not None
                if gate is not None and gate != h["gate"] and not (row_gate and rel in NO_GATE_CHECK):
                    offenders.append(f"{where}: says gate {gate!r} for {route}; {h['name']} is gated by {h['gate']!r}")
        assert found_in_file, f"admin-ui/src/{rel} no longer cites {targets}; drop it from CHECKED"
    assert checked["metrics_api.py"] >= 20 and min(checked.values()) >= 1, f"the scan is not seeing the files: {checked}"
    assert checked["user_prefs.py"] >= 10 and checked["notifications/routes.py"] >= 10, checked

    # Cites into the other notifications modules: each lands on a return statement or a def.
    module_cites = 0
    for p in sorted(ADMIN_SRC.rglob("*")):
        if p.suffix not in {".js", ".jsx"}:
            continue
        rel = str(p.relative_to(ADMIN_SRC))
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines()):
            for m in NOTIF_MODULE_CITE.finditer(line):
                module, n = m.group(1), int(m.group(2))
                src = SIDECAR / "notifications" / f"{module}.py"
                module_cites += 1
                if not src.is_file():
                    offenders.append(f"admin-ui/src/{rel}:{i + 1}: notifications/{module}.py does not exist")
                    continue
                tree = ast.parse(src.read_text(encoding="utf-8"))
                ok = {x.lineno for x in ast.walk(tree)
                      if isinstance(x, (ast.Return, ast.FunctionDef, ast.AsyncFunctionDef))}
                if n not in ok:
                    offenders.append(f"admin-ui/src/{rel}:{i + 1}: notifications/{module}.py:{n} is not a return "
                                     f"or a def line")
    assert module_cites >= 3, f"the scan is not seeing the notifications module cites: {module_cites}"
    assert offenders == [], "\n".join(offenders)
