import { consoleGate } from './consoleRoles.js'

/**
 * Shell pages / panels vs Admin API gates (W4-R R4 honesty).
 * Offers must track server admits — never open a surface the API refuses for the role.
 *
 * @typedef {{
 *   canAuditRead?: boolean,
 *   canPolicyEdit?: boolean,
 *   isAdmin?: boolean,
 *   isSocAnalyst?: boolean,
 * }} ShellAuth
 */

/**
 * Server gate metadata for each shell surface. `admitsSoc` is true only when a
 * soc_analyst Bearer is accepted.
 */
export const SHELL_SURFACE_SERVER = {
  health: {
    route: 'GET /api/dashboard/system-health',
    gate: 'get_admin_identity',
    cite: 'sidecar/app/metrics_api.py:2332',
    admitsSoc: true,
  },
  alerts: {
    route: 'GET /admin/notifications/inbox',
    gate: 'console',
    cite: 'sidecar/app/notifications/routes.py:43',
    admitsSoc: true,
  },
  settings: {
    route: 'GET /api/user/preferences',
    // get_preferences / put_preferences: require_role("console") (W8 spec §5.2).
    gate: 'console',
    cite: 'sidecar/app/user_prefs.py:92',
    admitsSoc: true,
  },
  aboutEdition: {
    route: 'GET /admin/about',
    gate: 'auditor',
    cite: 'sidecar/app/licensing/routes.py:356',
    admitsSoc: false,
  },
  notificationBell: {
    route: 'GET /admin/notifications/inbox',
    gate: 'console',
    cite: 'sidecar/app/notifications/routes.py:43',
    admitsSoc: true,
  },
  // Alerts page tabs beyond the open problems: How often / Where they go (auditor-gated reads).
  alertsHowOften: {
    route: 'GET /admin/notifications/preferences',
    gate: 'auditor',
    cite: 'sidecar/app/notifications/routes.py:197',
    admitsSoc: false,
  },
  alertsWhere: {
    route: 'GET /admin/notifications',
    gate: 'auditor',
    cite: 'sidecar/app/notifications/routes.py:22',
    admitsSoc: false,
  },
  healthSelfTest: {
    route: 'GET /admin/selftest/last',
    gate: 'auditor',
    cite: 'sidecar/app/selftest/routes.py:22',
    admitsSoc: false,
  },
  healthAuditTrail: {
    route: 'GET /admin/audit/verify',
    gate: 'audit_reader',
    cite: 'sidecar/app/admin.py:1340',
    admitsSoc: false,
  },
  overviewAbout: {
    route: 'GET /admin/about',
    gate: 'auditor',
    cite: 'sidecar/app/licensing/routes.py:356',
    admitsSoc: false,
  },
  preferences: {
    route: 'GET /api/user/preferences',
    // get_preferences / put_preferences: require_role("console") (W8 spec §5.2).
    gate: 'console',
    cite: 'sidecar/app/user_prefs.py:92',
    admitsSoc: true,
  },
}

/**
 * Which shell surfaces to offer for the signed-in console role.
 * Server ``auditor`` admits elevated | auditor | policy_editor (not soc_analyst).
 * Server ``audit_reader`` admits elevated | auditor only.
 * Server ``console`` admits every console role (incl. soc_analyst, helpdesk); the inbox scopes
 * rows per role on the server (notifications/scope.py), acknowledge / close stay admin-only.
 *
 * @param {ShellAuth} auth
 */
export function shellSurfaceAccess(auth) {
  const audit = Boolean(auth?.canAuditRead)
  const policy = Boolean(auth?.canPolicyEdit)
  const admin = Boolean(auth?.isAdmin)
  // Mirror sidecar rbac.require_role("auditor").
  const auditorGate = audit || policy || admin
  // Mirror sidecar rbac.require_role("audit_reader").
  const auditReaderGate = audit || admin
  // Mirror sidecar rbac.require_role("console").
  const consoleRoleGate = consoleGate(auth)
  return {
    health: true,
    alerts: consoleRoleGate,
    alertsHowOften: auditorGate,
    alertsWhere: auditorGate,
    settings: consoleRoleGate,
    aboutEdition: auditorGate,
    notificationBell: consoleRoleGate,
    healthSelfTest: auditorGate,
    healthAuditTrail: auditReaderGate,
    overviewAbout: auditorGate,
    preferences: consoleRoleGate,
  }
}
