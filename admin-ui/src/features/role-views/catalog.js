/**
 * W4-VIEWS — role landing view catalog.
 *
 * Every measured tile cites an existing Admin API (file:line). Tiles without a
 * measured source set ``notMeasured`` (honest gap) — never a placeholder number.
 *
 * View ↔ console role (W4-R + stand-ins until W4-H / a dedicated NOC or CISO role):
 * - noc         → auditor | admin | superadmin (wallboard; design stand-in for NOC)
 * - soc         → soc_analyst | admin | superadmin
 * - systems     → admin | superadmin
 * - auditor     → auditor | admin | superadmin
 * - technician  → helpdesk (W4-H; inert until that role exists in the session)
 * - manager     → admin | superadmin (manager / CISO summary; no dedicated role yet)
 */

/** @typedef {'noc' | 'soc' | 'systems' | 'auditor' | 'technician' | 'manager'} RoleViewId */

/** @typedef {'session' | 'console' | 'activity_read' | 'auditor' | 'audit_reader' | 'admin' | 'superadmin' | 'soc_reader' | 'admin_or_soc' | 'endpoint_reader' | 'appeals_read'} TileGate */

/**
 * @typedef {{
 *   route: string,
 *   cite: string,
 *   gate: TileGate,
 * }} TileApi
 */

/**
 * @typedef {{
 *   id: string,
 *   href: string,
 *   api?: TileApi,
 *   notMeasured?: string,
 * }} RoleTileDef
 */

/**
 * @typedef {{
 *   id: RoleViewId,
 *   wallboard?: boolean,
 *   tiles: RoleTileDef[],
 * }} RoleViewDef
 */

/** @type {RoleViewId[]} */
export const ROLE_VIEW_IDS = ['noc', 'soc', 'systems', 'auditor', 'technician', 'manager']

/** Default when several views are allowed (highest wins after stored preference). */
export const DEFAULT_VIEW_PRIORITY = /** @type {RoleViewId[]} */ ([
  'systems',
  'soc',
  'auditor',
  'noc',
  'manager',
  'technician',
])

/**
 * @type {Record<RoleViewId, RoleViewDef>}
 */
export const ROLE_VIEWS = {
  noc: {
    id: 'noc',
    wallboard: true,
    tiles: [
      {
        id: 'noc.gateways',
        href: '/health',
        api: {
          route: 'GET /api/dashboard/system-health',
          cite: 'sidecar/app/metrics_api.py:2347',
          gate: 'session',
        },
      },
      {
        id: 'noc.traffic',
        href: '/activity',
        api: {
          route: 'GET /api/dashboard/traffic-summary',
          cite: 'sidecar/app/metrics_api.py:1133',
          gate: 'auditor',
        },
      },
      {
        id: 'noc.errors',
        href: '/health',
        api: {
          route: 'GET /api/dashboard/runtime-errors',
          cite: 'sidecar/app/metrics_api.py:2936',
          gate: 'auditor',
        },
      },
      {
        id: 'noc.latency',
        href: '/health',
        api: {
          route: 'GET /api/dashboard/system-health',
          cite: 'sidecar/app/metrics_api.py:2347',
          gate: 'session',
        },
      },
      {
        id: 'noc.sessions',
        href: '/investigate/safe-browser',
        api: {
          route: 'GET /admin/rbi/status',
          cite: 'sidecar/app/admin_rbi.py:99',
          gate: 'admin_or_soc',
        },
      },
      {
        id: 'noc.dns',
        href: '/protect/dns-blocking',
        api: {
          route: 'GET /api/v1/admin/dns/status',
          cite: 'sidecar/app/dns/admin_routes.py:41',
          gate: 'auditor',
        },
      },
      {
        id: 'noc.directory',
        href: '/directory',
        api: {
          route: 'GET /admin/directory/sync-status',
          cite: 'sidecar/app/admin_directory_users.py:316',
          gate: 'admin',
        },
      },
      {
        id: 'noc.siem',
        href: '/reports/siem',
        api: {
          route: 'GET /admin/integrations/log-export',
          cite: 'sidecar/app/integrations/routes.py:265',
          gate: 'admin',
        },
      },
      {
        id: 'noc.cert',
        href: '/certificates',
        api: {
          route: 'GET /admin/certificates/status',
          cite: 'sidecar/app/certificates.py:568',
          gate: 'auditor',
        },
      },
      {
        id: 'noc.alerts',
        href: '/alerts',
        api: {
          route: 'GET /admin/notifications/inbox',
          // Response body built in inbox.list_items (severity→count for state=open).
          // require_role("console") (notifications/routes.py:43); auditor and up see every category.
          cite: 'sidecar/app/notifications/inbox.py:590',
          gate: 'console',
        },
      },
      {
        id: 'noc.whomToCall',
        href: '/health',
        notMeasured:
          'Tasks place (W4-TASKS) is not built — no long-task started_by feed for "whom to call"',
      },
      {
        id: 'noc.capacitySeats',
        href: '/settings/licence',
        notMeasured:
          'Secure-browser seats are on GET /admin/rbi/status; named licence seats are separate — no single "capacity" counter for proxy sessions',
      },
    ],
  },

  soc: {
    id: 'soc',
    tiles: [
      {
        id: 'soc.cases',
        href: '/cases',
        api: {
          route: 'GET /api/v1/cases',
          cite: 'sidecar/app/correlation/routes.py:53',
          gate: 'soc_reader',
        },
      },
      {
        id: 'soc.dlp',
        href: '/data-leaks',
        api: {
          route: 'GET /api/v1/admin/dlp/stats',
          cite: 'sidecar/app/routes/dlp_events.py:703',
          gate: 'soc_reader',
        },
      },
      {
        id: 'soc.blocks',
        href: '/activity',
        api: {
          route: 'GET /api/dashboard/traffic-requests',
          cite: 'sidecar/app/metrics_api.py:755',
          // require_role("activity_read") (rbac.py: soc_reader roles or helpdesk).
          gate: 'activity_read',
        },
      },
      {
        id: 'soc.siem',
        href: '/reports/siem',
        api: {
          route: 'GET /admin/integrations/log-export',
          cite: 'sidecar/app/integrations/routes.py:265',
          gate: 'admin',
        },
      },
      {
        id: 'soc.alerts',
        href: '/alerts',
        api: {
          route: 'GET /admin/notifications/inbox',
          // require_role("console") (notifications/routes.py:43); the server scopes rows and counts to
          // the role's categories (notifications/scope.py: soc_analyst → security + dlp; auditor and up → all).
          cite: 'sidecar/app/notifications/inbox.py:590',
          gate: 'console',
        },
      },
      {
        id: 'soc.phish',
        href: '/protect/phishing',
        notMeasured:
          'Phish status is require_role("auditor") (phish/routes.py:68); soc_analyst alone cannot call it',
      },
      {
        id: 'soc.scan',
        href: '/protect/file-scanning',
        notMeasured:
          'Scan status is require_role("auditor") (scan/admin_routes.py:21); soc_analyst alone cannot call it',
      },
      {
        id: 'soc.riskyPeople',
        href: '/activity',
        api: {
          route: 'GET /api/dashboard/top-subjects',
          // W8C-3: people by blocks as day-scoped codes only (no name / team / PC); same read as top.users.
          cite: 'sidecar/app/dashboard_trends.py:732',
          gate: 'soc_reader',
        },
      },
      {
        id: 'soc.trends',
        href: '/activity',
        notMeasured:
          'Blocked/warned/isolated trend series need auditor-gated verdict-counts; soc_analyst alone cannot call them',
      },
    ],
  },

  systems: {
    id: 'systems',
    tiles: [
      {
        id: 'systems.services',
        href: '/health',
        api: {
          route: 'GET /api/dashboard/system-health',
          cite: 'sidecar/app/metrics_api.py:2347',
          gate: 'session',
        },
      },
      {
        id: 'systems.details',
        href: '/health',
        api: {
          route: 'GET /api/dashboard/health-details',
          cite: 'sidecar/app/metrics_api.py:1417',
          gate: 'auditor',
        },
      },
      {
        id: 'systems.about',
        href: '/about-edition',
        api: {
          route: 'GET /admin/about',
          cite: 'sidecar/app/licensing/routes.py:356',
          gate: 'auditor',
        },
      },
      {
        id: 'systems.cert',
        href: '/certificates',
        api: {
          route: 'GET /admin/certificates/status',
          cite: 'sidecar/app/certificates.py:568',
          gate: 'auditor',
        },
      },
      {
        id: 'systems.backups',
        href: '/backup',
        api: {
          // backup_api.py router prefix is /api; there is no /admin/backups route.
          route: 'GET /api/backups',
          cite: 'sidecar/app/backup_api.py:858',
          gate: 'superadmin',
        },
      },
      {
        id: 'systems.directory',
        href: '/directory',
        api: {
          route: 'GET /admin/directory/sync-status',
          cite: 'sidecar/app/admin_directory_users.py:316',
          gate: 'admin',
        },
      },
      {
        id: 'systems.siem',
        href: '/reports/siem',
        api: {
          route: 'GET /admin/integrations/log-export',
          cite: 'sidecar/app/integrations/routes.py:265',
          gate: 'admin',
        },
      },
      {
        id: 'systems.cpuRamDisk',
        href: '/health',
        api: {
          route: 'GET /api/dashboard/disk-usage',
          // W4-HW-d host disk report (503 when the host agent cannot answer); CPU and RAM stay
          // "not measured" in the value itself (same as the system.resources widget).
          cite: 'sidecar/app/metrics_api.py:2314',
          gate: 'auditor',
        },
      },
      {
        id: 'systems.storageRetention',
        href: '/settings',
        notMeasured: 'Retention settings UI is W4-H; no measured storage-by-kind tile yet',
      },
      {
        id: 'systems.tasks',
        href: '/health',
        notMeasured: 'Tasks place (W4-TASKS) is not built',
      },
      {
        id: 'systems.tpmEncryption',
        href: '/health',
        notMeasured: 'TPM / disk-encryption progress is W4-HW-d; not a dashboard counter today',
      },
      {
        id: 'systems.updates',
        href: '/updates',
        notMeasured: 'Version, update and rollback live on System > Updates (superadmin); no tile counter',
      },
    ],
  },

  auditor: {
    id: 'auditor',
    tiles: [
      {
        id: 'auditor.adminChanges',
        href: '/admin-changes',
        api: {
          route: 'GET /admin/audit',
          cite: 'sidecar/app/admin.py:1282',
          gate: 'audit_reader',
        },
      },
      {
        id: 'auditor.roles',
        href: '/admins',
        api: {
          route: 'GET /admin/users',
          cite: 'sidecar/app/admin.py:1434',
          gate: 'admin',
        },
      },
      {
        id: 'auditor.evidence',
        href: '/reports/audit-evidence',
        api: {
          route: 'GET /admin/audit/verify',
          cite: 'sidecar/app/admin.py:1357',
          gate: 'audit_reader',
        },
      },
      {
        id: 'auditor.reports',
        href: '/reports',
        notMeasured: 'No report-archive index API with hashes on the landing path today',
      },
      {
        id: 'auditor.policyVersions',
        href: '/rules',
        notMeasured: 'No policy version history counter on a read API for the landing tile',
      },
      {
        id: 'auditor.retention',
        href: '/settings',
        notMeasured: 'Retention settings UI is W4-H',
      },
    ],
  },

  technician: {
    id: 'technician',
    tiles: [
      {
        id: 'technician.search',
        href: '/activity',
        notMeasured:
          'Helpdesk scoped search (person/PC/IP) lands with W4-H; ShellSearch is admin-wide today',
      },
      {
        id: 'technician.whyBlocked',
        href: '/activity',
        notMeasured: 'Plain-language why-blocked for a single subject needs the helpdesk Activity scope (W4-H)',
      },
      {
        id: 'technician.agent',
        href: '/computers',
        api: {
          route: 'GET /admin/endpoints',
          // W4-H: endpoint_reader (helpdesk passes); the health tiles over the live view (same read as gauge.fleet).
          cite: 'sidecar/app/pilot/admin_routes.py:169',
          gate: 'endpoint_reader',
        },
      },
      {
        id: 'technician.appeals',
        href: '/access-requests',
        api: {
          route: 'GET /admin/appeals',
          // W4-H: appeals_read; helpdesk-only sessions see only the appeals assigned to them.
          cite: 'sidecar/app/admin_appeals.py:53',
          gate: 'appeals_read',
        },
      },
    ],
  },

  manager: {
    id: 'manager',
    tiles: [
      {
        id: 'manager.licence',
        href: '/settings/licence',
        api: {
          route: 'GET /admin/license/status',
          cite: 'sidecar/app/licensing/routes.py:51',
          gate: 'auditor',
        },
      },
      {
        id: 'manager.blocks',
        href: '/activity',
        api: {
          route: 'GET /api/dashboard/verdict-counts',
          cite: 'sidecar/app/metrics_api.py:366',
          gate: 'auditor',
        },
      },
      {
        id: 'manager.topBlocked',
        href: '/activity',
        api: {
          route: 'GET /api/dashboard/top-blocked-domains',
          cite: 'sidecar/app/metrics_api.py:1000',
          gate: 'auditor',
        },
      },
      {
        id: 'manager.cases',
        href: '/cases',
        api: {
          route: 'GET /api/v1/cases?status=open',
          cite: 'sidecar/app/correlation/routes.py:70',
          gate: 'soc_reader',
        },
      },
      {
        id: 'manager.coveragePct',
        href: '/computers',
        notMeasured:
          'No "% PCs protected" measurement — licence named seats are not the same as protection coverage',
      },
      {
        id: 'manager.weeklyTrends',
        href: '/reports',
        notMeasured: 'No weekly manager/CISO trend roll-up API today',
      },
    ],
  },
}

/** Flat list of every tile (for mapping tests). */
export function allTiles() {
  /** @type {RoleTileDef[]} */
  const out = []
  for (const id of ROLE_VIEW_IDS) {
    out.push(...ROLE_VIEWS[id].tiles)
  }
  return out
}
