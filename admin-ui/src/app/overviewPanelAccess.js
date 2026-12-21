import { consoleGate } from './consoleRoles.js'

/**
 * Overview query / panel enablement vs Admin API gates.
 * Keep in sync with sidecar require_role / get_admin_identity (cites below).
 *
 * @typedef {{
 *   canAuditRead?: boolean,
 *   canPolicyEdit?: boolean,
 *   isAdmin?: boolean,
 *   isSocAnalyst?: boolean,
 * }} OverviewAuth
 */

/**
 * Server gate metadata for each Overview panel. `admitsSoc` is true only when a
 * soc_analyst Bearer is accepted (soc_reader, admin_or_soc, or get_admin_identity).
 */
export const OVERVIEW_PANEL_SERVER = {
  systemHealth: {
    route: 'GET /api/dashboard/system-health',
    gate: 'get_admin_identity',
    cite: 'sidecar/app/metrics_api.py:2332',
    admitsSoc: true,
  },
  healthDetails: {
    route: 'GET /api/dashboard/health-details',
    gate: 'auditor',
    cite: 'sidecar/app/metrics_api.py:1402',
    admitsSoc: false,
  },
  verdictCounts: {
    route: 'GET /api/dashboard/verdict-counts',
    gate: 'auditor',
    cite: 'sidecar/app/metrics_api.py:366',
    admitsSoc: false,
  },
  trafficSummary: {
    route: 'GET /api/dashboard/traffic-summary',
    gate: 'auditor',
    cite: 'sidecar/app/metrics_api.py:1133',
    admitsSoc: false,
  },
  topBlocked: {
    route: 'GET /api/dashboard/top-blocked-domains',
    gate: 'auditor',
    cite: 'sidecar/app/metrics_api.py:1000',
    admitsSoc: false,
  },
  latestBlocks: {
    route: 'GET /api/dashboard/traffic-requests',
    gate: 'soc_reader',
    cite: 'sidecar/app/metrics_api.py:755',
    admitsSoc: true,
  },
  appeals: {
    route: 'GET /admin/appeals',
    gate: 'auditor',
    cite: 'sidecar/app/admin_appeals.py:57',
    admitsSoc: false,
  },
  license: {
    route: 'GET /admin/license/status',
    gate: 'auditor',
    cite: 'sidecar/app/licensing/routes.py:51',
    admitsSoc: false,
  },
  inbox: {
    route: 'GET /admin/notifications/inbox',
    gate: 'console',
    cite: 'sidecar/app/notifications/routes.py:43',
    admitsSoc: true,
  },
  preferences: {
    route: 'GET /api/user/preferences',
    // get_preferences / put_preferences: require_role("console") (W8 spec §5.2).
    gate: 'console',
    cite: 'sidecar/app/user_prefs.py:92',
    admitsSoc: true,
  },
  cert: {
    route: 'GET /admin/certificates/status',
    gate: 'admin',
    cite: 'admin-only (isAdmin UI)',
    admitsSoc: false,
  },
}

/**
 * Which Overview panels/queries to enable for the signed-in console role.
 * Must not enable a panel whose OVERVIEW_PANEL_SERVER.admitsSoc is false for soc-only.
 *
 * @param {OverviewAuth} auth
 */
export function overviewPanelAccess(auth) {
  const audit = Boolean(auth?.canAuditRead)
  const policy = Boolean(auth?.canPolicyEdit)
  const admin = Boolean(auth?.isAdmin)
  const soc = Boolean(auth?.isSocAnalyst)
  // Server ``auditor`` admits elevated | auditor | policy_editor.
  const auditorGate = audit || policy || admin
  // Server ``soc_reader`` admits elevated | auditor | policy_editor | soc_analyst.
  // UI keeps policy-editor-without-audit off investigate traffic (C-2); soc is explicit.
  const socReaderUi = audit || soc
  return {
    systemHealth: audit || policy || admin || soc,
    healthDetails: audit,
    verdictCounts: audit,
    trafficSummary: audit,
    topBlocked: audit,
    latestBlocks: socReaderUi,
    appeals: audit || policy,
    license: auditorGate,
    // Server ``console``; rows scoped per role (notifications/scope.py, W8C-1).
    inbox: consoleGate(auth),
    // Server ``console`` (user_prefs.py:92).
    preferences: consoleGate(auth),
    cert: admin,
  }
}
