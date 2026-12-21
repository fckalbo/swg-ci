"""W8 "Your console": server copy of the dashboard widget registry (spec §4).

Mirror of ``admin-ui/src/features/dashboard/registry.js`` (the JSON block between the
``registry-json`` markers). ``sidecar/tests/test_w8c_dashboard_registry.py`` keeps the two
copies equal and checks every offered ``route`` against the real FastAPI gate, so the
catalog can never offer a widget whose data route refuses the role (R10/R11).

Fields of a widget:
- ``id``, ``kind`` (kpi | trend | top | health | gauge | list), ``group`` (catalog group),
  ``sizes`` / ``defaultSize`` (S | M | L), ``href`` (page the widget opens);
- ``route`` (the existing read the widget calls after Add) and ``gate`` (that route's
  ``require_role`` value; ``session`` = any signed-in console session);
- ``module`` (``config/modules/registry.yaml`` id, route answers 409 when off) and
  ``licence`` (``licensing.schema.Feature`` value, route answers 402/403 when absent);
- ``source`` (database | prometheus | probe | licence) named on the widget;
- ``preview`` (always ``static``: catalog cards show a thumbnail, never live data, R14);
- ``notMeasured`` (reason): never offered in the catalog; only kept in a role default
  where today's role view already shows the gap (spec §4).
"""

from __future__ import annotations

from typing import Any

# Order: the highest console role decides which role default / company default applies.
ROLE_ORDER: tuple[str, ...] = (
    "superadmin",
    "admin",
    "soc_analyst",
    "auditor",
    "policy_editor",
    "helpdesk",
)

SIZES: tuple[str, ...] = ("S", "M", "L")
MAX_DASHBOARDS = 3
MAX_WIDGETS_PER_DASHBOARD = 24
MAX_BODY_BYTES = 16 * 1024

WIDGETS: list[dict[str, Any]] = [
    {
        "id": "kpi.requests",
        "kind": "kpi",
        "group": "web",
        "sizes": ["S", "M"],
        "defaultSize": "S",
        "href": "/activity",
        "route": "GET /api/dashboard/verdict-counts",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "trend.traffic",
        "kind": "trend",
        "group": "web",
        "sizes": ["M", "L"],
        "defaultSize": "M",
        "href": "/activity",
        "route": "GET /api/dashboard/traffic-summary",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "trend.ai",
        "kind": "trend",
        "group": "web",
        "sizes": ["M", "L"],
        "defaultSize": "M",
        "href": "/health",
        "route": "GET /api/dashboard/prometheus/funnel",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "prometheus",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "trend.latency",
        "kind": "trend",
        "group": "web",
        "sizes": ["M", "L"],
        "defaultSize": "M",
        "href": "/health",
        "route": None,
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "prometheus",
        "preview": "static",
        "notMeasured": "Time per request step is not recorded: swg_classify_latency_seconds is never observed (B6)",
    },
    {
        "id": "top.blockedSites",
        "kind": "top",
        "group": "web",
        "sizes": ["M", "L"],
        "defaultSize": "M",
        "href": "/activity",
        "route": "GET /api/dashboard/top-blocked-domains",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "top.users",
        "kind": "top",
        "group": "security",
        "sizes": ["M", "L"],
        "defaultSize": "M",
        "href": "/activity",
        "route": "GET /api/dashboard/top-subjects",
        "gate": "soc_reader",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": "No ranked people / PCs read with pseudonym codes on this build (top-subjects is W8C-3); by data sent is not recorded",
    },
    {
        "id": "top.apps",
        "kind": "top",
        "group": "security",
        "sizes": ["M", "L"],
        "defaultSize": "M",
        "href": "/apps/cloud",
        "route": None,
        "gate": "auditor",
        "module": "casb",
        "licence": "shadow_it_analytics",
        "source": "database",
        "preview": "static",
        "notMeasured": "No unofficial-cloud-apps-by-team read exists yet (only access grants)",
    },
    {
        "id": "health.strip",
        "kind": "health",
        "group": "system",
        "sizes": ["L"],
        "defaultSize": "L",
        "href": "/health",
        "route": "GET /api/dashboard/system-health",
        "gate": "session",
        "module": None,
        "licence": None,
        "source": "probe",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "gauge.fleet",
        "kind": "gauge",
        "group": "pcs",
        "sizes": ["S", "M"],
        "defaultSize": "S",
        "href": "/computers",
        "route": "GET /admin/endpoints",
        "gate": "endpoint_reader",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "gauge.licence",
        "kind": "gauge",
        "group": "pcs",
        "sizes": ["S", "M"],
        "defaultSize": "S",
        "href": "/settings/licence",
        "route": "GET /admin/license/status",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "licence",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "dlp.flags",
        "kind": "list",
        "group": "security",
        "sizes": ["S", "M"],
        "defaultSize": "M",
        "href": "/data-leaks",
        "route": "GET /api/v1/admin/dlp/stats",
        "gate": "soc_reader",
        "module": "dlp",
        "licence": "dlp_scanning",
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "certs.expiry",
        "kind": "kpi",
        "group": "system",
        "sizes": ["S"],
        "defaultSize": "S",
        "href": "/certificates",
        "route": "GET /admin/certificates/status",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "probe",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "alerts.open",
        "kind": "list",
        "group": "security",
        "sizes": ["S", "M"],
        "defaultSize": "S",
        "href": "/alerts",
        "route": "GET /admin/notifications/inbox",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "rbi.sessions",
        "kind": "kpi",
        "group": "security",
        "sizes": ["S"],
        "defaultSize": "S",
        "href": "/investigate/safe-browser",
        "route": "GET /admin/rbi/sessions",
        "gate": "admin_or_soc",
        "module": "rbi",
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "cases.open",
        "kind": "kpi",
        "group": "security",
        "sizes": ["S", "M"],
        "defaultSize": "S",
        "href": "/cases",
        "route": "GET /api/v1/cases",
        "gate": "soc_reader",
        "module": "onestory",
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "appeals.pending",
        "kind": "kpi",
        "group": "web",
        "sizes": ["S"],
        "defaultSize": "S",
        "href": "/appeals",
        "route": "GET /admin/appeals",
        "gate": "appeals_read",
        "module": None,
        "licence": None,
        "source": "database",
        "preview": "static",
        "notMeasured": None,
    },
    {
        "id": "system.resources",
        "kind": "gauge",
        "group": "system",
        "sizes": ["S", "M"],
        "defaultSize": "S",
        "href": "/system-health",
        "route": "GET /api/dashboard/disk-usage",
        "gate": "auditor",
        "module": None,
        "licence": None,
        "source": "probe",
        "preview": "static",
        "notMeasured": None,
    },
]

# Health strip items (R11): composed per role on the server from the gate of each item's read.
HEALTH_ITEMS: list[dict[str, Any]] = [
    {"id": "gateways", "route": "GET /api/dashboard/system-health", "gate": "session", "module": None, "notMeasured": None},
    {"id": "ai_check", "route": "GET /api/dashboard/system-health", "gate": "session", "module": None, "notMeasured": None},
    {"id": "ai_check_time", "route": "GET /api/dashboard/health-details", "gate": "auditor", "module": None, "notMeasured": None},
    {"id": "certificates", "route": "GET /admin/certificates/status", "gate": "auditor", "module": None, "notMeasured": None},
    {"id": "directory", "route": "GET /admin/directory/sync-status", "gate": "admin", "module": None, "notMeasured": None},
    {"id": "safe_browser", "route": "GET /admin/rbi/status", "gate": "admin_or_soc", "module": "rbi", "notMeasured": None},
    {
        "id": "upstream",
        "route": None,
        "gate": "session",
        "module": None,
        "notMeasured": "Check not set up: the synthetic Internet / upstream probe is not installed (B10)",
    },
    {
        "id": "db_replica",
        "route": None,
        "gate": "session",
        "module": None,
        "notMeasured": "Database replica is not measured: no replica exporter (B11)",
    },
]

# Registry role defaults (spec §4 "Role defaults"): [widget id, size].
ROLE_DEFAULTS: dict[str, list[list[str]]] = {
    "superadmin": [
        ["alerts.open", "S"], ["kpi.requests", "S"], ["trend.traffic", "M"], ["health.strip", "L"],
        ["gauge.fleet", "S"], ["gauge.licence", "S"], ["certs.expiry", "S"], ["top.blockedSites", "M"],
    ],
    "admin": [
        ["alerts.open", "S"], ["kpi.requests", "S"], ["trend.traffic", "M"], ["health.strip", "L"],
        ["gauge.fleet", "S"], ["gauge.licence", "S"], ["certs.expiry", "S"], ["top.blockedSites", "M"],
    ],
    "soc_analyst": [
        ["dlp.flags", "M"], ["cases.open", "S"], ["top.users", "M"], ["rbi.sessions", "S"], ["health.strip", "L"],
    ],
    "auditor": [
        ["alerts.open", "S"], ["kpi.requests", "S"], ["trend.traffic", "M"], ["certs.expiry", "S"],
        ["gauge.licence", "S"], ["health.strip", "L"],
    ],
    "policy_editor": [
        ["alerts.open", "S"], ["kpi.requests", "S"], ["trend.traffic", "M"], ["certs.expiry", "S"],
        ["gauge.licence", "S"], ["health.strip", "L"],
    ],
    "helpdesk": [
        ["gauge.fleet", "S"], ["appeals.pending", "S"], ["health.strip", "L"],
    ],
}

# Not-measured widgets a role default may show as an explicit gap tile, because that role's
# view already shows the same gap today (role-views/catalog.js soc.riskyPeople).
ROLE_DEFAULT_GAPS: dict[str, list[str]] = {"soc_analyst": ["top.users"]}

WIDGETS_BY_ID: dict[str, dict[str, Any]] = {w["id"]: w for w in WIDGETS}


def widget(widget_id: str) -> dict[str, Any] | None:
    return WIDGETS_BY_ID.get(widget_id)


def primary_role(roles: list[str] | set[str] | tuple[str, ...]) -> str | None:
    have = {str(r).strip() for r in roles or [] if str(r).strip()}
    for role in ROLE_ORDER:
        if role in have:
            return role
    return None
