/**
 * W8 "Your console": dashboard widget data registry (spec §4). Data only; the page UI is W8C-4.
 *
 * The block between the registry-json markers is strict JSON and is mirrored on the server by
 * sidecar/app/dashboard/registry.py. sidecar/tests/test_w8c_dashboard_registry.py fails when the
 * two copies differ, and checks every offered route against the real server gate.
 *
 * The client never decides role visibility on its own: the catalog the UI renders is
 * GET /api/user/dashboard/catalog, and GET /api/user/dashboard returns the layout and the
 * health strip already filtered for this role, edition and modules. This file only describes
 * what each widget id is (kind, sizes, the read it calls after Add, the page it opens).
 *
 * - gate: the route's require_role value ('session' = any signed-in console session).
 * - module / licence: the route answers 409 module_off / 402-403 when they are off.
 * - preview: always 'static' (R14): a catalog card shows a thumbnail, live data only after Add.
 * - notMeasured: never offered in the catalog; a role default keeps it as an explicit gap tile
 *   only where roleDefaultGaps lists it.
 */

/** @typedef {'S' | 'M' | 'L'} WidgetSize */

/**
 * @typedef {{
 *   id: string,
 *   kind: 'kpi' | 'trend' | 'top' | 'health' | 'gauge' | 'list',
 *   group: 'web' | 'security' | 'pcs' | 'system',
 *   sizes: WidgetSize[],
 *   defaultSize: WidgetSize,
 *   href: string,
 *   route: string | null,
 *   gate: string,
 *   module: string | null,
 *   licence: string | null,
 *   source: 'database' | 'prometheus' | 'probe' | 'licence',
 *   preview: 'static',
 *   notMeasured: string | null,
 * }} WidgetDef
 */

export const REGISTRY = Object.freeze(/* registry-json:begin */
{
  "roleOrder": [
    "superadmin",
    "admin",
    "soc_analyst",
    "auditor",
    "policy_editor",
    "helpdesk"
  ],
  "limits": {
    "maxDashboards": 3,
    "maxWidgetsPerDashboard": 24,
    "maxBodyBytes": 16384
  },
  "widgets": [
    {
      "id": "kpi.requests",
      "kind": "kpi",
      "group": "web",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "S",
      "href": "/activity",
      "route": "GET /api/dashboard/verdict-counts",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "trend.traffic",
      "kind": "trend",
      "group": "web",
      "sizes": [
        "M",
        "L"
      ],
      "defaultSize": "M",
      "href": "/activity",
      "route": "GET /api/dashboard/trends/traffic",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "trend.ai",
      "kind": "trend",
      "group": "web",
      "sizes": [
        "M",
        "L"
      ],
      "defaultSize": "M",
      "href": "/health",
      "route": "GET /api/dashboard/trends/ai_checked",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "prometheus",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "trend.latency",
      "kind": "trend",
      "group": "web",
      "sizes": [
        "M",
        "L"
      ],
      "defaultSize": "M",
      "href": "/health",
      "route": null,
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "prometheus",
      "preview": "static",
      "notMeasured": "Time per request step is not recorded: swg_classify_latency_seconds is never observed (B6)"
    },
    {
      "id": "top.blockedSites",
      "kind": "top",
      "group": "web",
      "sizes": [
        "M",
        "L"
      ],
      "defaultSize": "M",
      "href": "/activity",
      "route": "GET /api/dashboard/top-blocked-domains",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "top.users",
      "kind": "top",
      "group": "security",
      "sizes": [
        "M",
        "L"
      ],
      "defaultSize": "M",
      "href": "/activity",
      "route": "GET /api/dashboard/top-subjects",
      "gate": "soc_reader",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "top.apps",
      "kind": "top",
      "group": "security",
      "sizes": [
        "M",
        "L"
      ],
      "defaultSize": "M",
      "href": "/apps/cloud",
      "route": null,
      "gate": "auditor",
      "module": "casb",
      "licence": "shadow_it_analytics",
      "source": "database",
      "preview": "static",
      "notMeasured": "No unofficial-cloud-apps-by-team read exists yet (only access grants)"
    },
    {
      "id": "health.strip",
      "kind": "health",
      "group": "system",
      "sizes": [
        "L"
      ],
      "defaultSize": "L",
      "href": "/health",
      "route": "GET /api/dashboard/system-health",
      "gate": "session",
      "module": null,
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "gauge.fleet",
      "kind": "gauge",
      "group": "pcs",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "S",
      "href": "/computers",
      "route": "GET /admin/endpoints",
      "gate": "endpoint_reader",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "gauge.licence",
      "kind": "gauge",
      "group": "pcs",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "S",
      "href": "/settings/licence",
      "route": "GET /admin/license/status",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "licence",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "dlp.flags",
      "kind": "list",
      "group": "security",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "M",
      "href": "/data-leaks",
      "route": "GET /api/v1/admin/dlp/stats",
      "gate": "soc_reader",
      "module": "dlp",
      "licence": "dlp_scanning",
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "certs.expiry",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/certificates",
      "route": "GET /admin/certificates/status",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "alerts.open",
      "kind": "list",
      "group": "security",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "S",
      "href": "/alerts",
      "route": "GET /admin/notifications/inbox",
      "gate": "console",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "rbi.sessions",
      "kind": "kpi",
      "group": "security",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/investigate/safe-browser",
      "route": "GET /admin/rbi/sessions",
      "gate": "admin_or_soc",
      "module": "rbi",
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "cases.open",
      "kind": "kpi",
      "group": "security",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "S",
      "href": "/cases",
      "route": "GET /api/v1/cases",
      "gate": "soc_reader",
      "module": "onestory",
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "appeals.pending",
      "kind": "kpi",
      "group": "web",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/appeals",
      "route": "GET /admin/appeals",
      "gate": "appeals_read",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "system.resources",
      "kind": "gauge",
      "group": "system",
      "sizes": [
        "S",
        "M"
      ],
      "defaultSize": "S",
      "href": "/system-health",
      "route": "GET /api/dashboard/disk-usage",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "errors.runtime",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/health",
      "route": "GET /api/dashboard/runtime-errors",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "prometheus",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "probe.latency",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/health",
      "route": "GET /api/dashboard/system-health",
      "gate": "session",
      "module": null,
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "dns.status",
      "kind": "kpi",
      "group": "security",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/protect/dns-blocking",
      "route": "GET /api/v1/admin/dns/status",
      "gate": "auditor",
      "module": "dns",
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "siem.export",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/reports/siem",
      "route": "GET /admin/integrations/log-export",
      "gate": "admin",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "services.detail",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/health",
      "route": "GET /api/dashboard/health-details",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "system.version",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/about-edition",
      "route": "GET /admin/about",
      "gate": "auditor",
      "module": null,
      "licence": null,
      "source": "probe",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "backups.list",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/backup",
      "route": "GET /api/backups",
      "gate": "superadmin",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "audit.changes",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/admin-changes",
      "route": "GET /admin/audit",
      "gate": "audit_reader",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "audit.evidence",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/reports/audit-evidence",
      "route": "GET /admin/audit/verify",
      "gate": "audit_reader",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    },
    {
      "id": "admins.roles",
      "kind": "kpi",
      "group": "system",
      "sizes": [
        "S"
      ],
      "defaultSize": "S",
      "href": "/admins",
      "route": "GET /admin/users",
      "gate": "admin",
      "module": null,
      "licence": null,
      "source": "database",
      "preview": "static",
      "notMeasured": null
    }
  ],
  "healthItems": [
    {
      "id": "gateways",
      "route": "GET /api/dashboard/system-health",
      "gate": "session",
      "module": null,
      "notMeasured": null
    },
    {
      "id": "ai_check",
      "route": "GET /api/dashboard/system-health",
      "gate": "session",
      "module": null,
      "notMeasured": null
    },
    {
      "id": "ai_check_time",
      "route": "GET /api/dashboard/health-details",
      "gate": "auditor",
      "module": null,
      "notMeasured": null
    },
    {
      "id": "certificates",
      "route": "GET /admin/certificates/status",
      "gate": "auditor",
      "module": null,
      "notMeasured": null
    },
    {
      "id": "directory",
      "route": "GET /admin/directory/sync-status",
      "gate": "admin",
      "module": null,
      "notMeasured": null
    },
    {
      "id": "safe_browser",
      "route": "GET /admin/rbi/status",
      "gate": "admin_or_soc",
      "module": "rbi",
      "notMeasured": null
    },
    {
      "id": "upstream",
      "route": "GET /api/dashboard/system-health",
      "gate": "session",
      "module": null,
      "notMeasured": null
    },
    {
      "id": "db_replica",
      "route": null,
      "gate": "session",
      "module": null,
      "notMeasured": "Database replica is not measured: no replica exporter (B11)"
    }
  ],
  "roleDefaults": {
    "superadmin": [
      [
        "alerts.open",
        "S"
      ],
      [
        "kpi.requests",
        "S"
      ],
      [
        "trend.traffic",
        "M"
      ],
      [
        "health.strip",
        "L"
      ],
      [
        "gauge.fleet",
        "S"
      ],
      [
        "gauge.licence",
        "S"
      ],
      [
        "certs.expiry",
        "S"
      ],
      [
        "top.blockedSites",
        "M"
      ],
      [
        "errors.runtime",
        "S"
      ],
      [
        "probe.latency",
        "S"
      ],
      [
        "rbi.sessions",
        "S"
      ],
      [
        "dns.status",
        "S"
      ],
      [
        "siem.export",
        "S"
      ],
      [
        "cases.open",
        "S"
      ],
      [
        "dlp.flags",
        "M"
      ],
      [
        "top.users",
        "M"
      ],
      [
        "services.detail",
        "S"
      ],
      [
        "system.version",
        "S"
      ],
      [
        "backups.list",
        "S"
      ],
      [
        "system.resources",
        "S"
      ],
      [
        "audit.changes",
        "S"
      ],
      [
        "audit.evidence",
        "S"
      ],
      [
        "admins.roles",
        "S"
      ]
    ],
    "admin": [
      [
        "alerts.open",
        "S"
      ],
      [
        "kpi.requests",
        "S"
      ],
      [
        "trend.traffic",
        "M"
      ],
      [
        "health.strip",
        "L"
      ],
      [
        "gauge.fleet",
        "S"
      ],
      [
        "gauge.licence",
        "S"
      ],
      [
        "certs.expiry",
        "S"
      ],
      [
        "top.blockedSites",
        "M"
      ],
      [
        "errors.runtime",
        "S"
      ],
      [
        "probe.latency",
        "S"
      ],
      [
        "rbi.sessions",
        "S"
      ],
      [
        "dns.status",
        "S"
      ],
      [
        "siem.export",
        "S"
      ],
      [
        "cases.open",
        "S"
      ],
      [
        "dlp.flags",
        "M"
      ],
      [
        "top.users",
        "M"
      ],
      [
        "services.detail",
        "S"
      ],
      [
        "system.version",
        "S"
      ],
      [
        "system.resources",
        "S"
      ],
      [
        "audit.changes",
        "S"
      ],
      [
        "audit.evidence",
        "S"
      ],
      [
        "admins.roles",
        "S"
      ]
    ],
    "soc_analyst": [
      [
        "dlp.flags",
        "M"
      ],
      [
        "cases.open",
        "S"
      ],
      [
        "top.users",
        "M"
      ],
      [
        "rbi.sessions",
        "S"
      ],
      [
        "alerts.open",
        "S"
      ],
      [
        "health.strip",
        "L"
      ]
    ],
    "auditor": [
      [
        "alerts.open",
        "S"
      ],
      [
        "kpi.requests",
        "S"
      ],
      [
        "trend.traffic",
        "M"
      ],
      [
        "certs.expiry",
        "S"
      ],
      [
        "gauge.licence",
        "S"
      ],
      [
        "health.strip",
        "L"
      ],
      [
        "errors.runtime",
        "S"
      ],
      [
        "probe.latency",
        "S"
      ],
      [
        "dns.status",
        "S"
      ],
      [
        "audit.changes",
        "S"
      ],
      [
        "audit.evidence",
        "S"
      ]
    ],
    "policy_editor": [
      [
        "alerts.open",
        "S"
      ],
      [
        "kpi.requests",
        "S"
      ],
      [
        "trend.traffic",
        "M"
      ],
      [
        "certs.expiry",
        "S"
      ],
      [
        "gauge.licence",
        "S"
      ],
      [
        "health.strip",
        "L"
      ]
    ],
    "helpdesk": [
      [
        "gauge.fleet",
        "S"
      ],
      [
        "appeals.pending",
        "S"
      ],
      [
        "health.strip",
        "L"
      ]
    ]
  },
  "roleDefaultGaps": {}
} /* registry-json:end */)

/** @type {WidgetDef[]} */
export const WIDGETS = REGISTRY.widgets

export const HEALTH_ITEMS = REGISTRY.healthItems

export const ROLE_DEFAULTS = REGISTRY.roleDefaults

export const LIMITS = REGISTRY.limits

const BY_ID = new Map(WIDGETS.map((w) => [w.id, w]))

/** @param {string} id @returns {WidgetDef | undefined} */
export function widgetById(id) {
  return BY_ID.get(id)
}

/** Widgets that may ever appear in a catalog (the server still filters per role). */
export function offerableWidgets() {
  return WIDGETS.filter((w) => !w.notMeasured)
}
