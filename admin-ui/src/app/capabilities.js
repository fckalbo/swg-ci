/**
 * W3-C1 capability map: minimum role (+ optional module) for pages and in-page actions.
 * Nav items, route guards and action buttons read this; the route-contract suite checks
 * CAPABILITY_API_ROUTES against sidecar require_role.
 */

/** @typedef {'auditor' | 'policy_editor' | 'admin' | 'superadmin'} CapRole */

/** @type {Record<CapRole, number>} */
export const ROLE_RANK = {
  auditor: 1,
  policy_editor: 2,
  admin: 3,
  superadmin: 4,
}

/**
 * @param {string} role
 * @returns {number}
 */
export function roleRank(role) {
  return ROLE_RANK[/** @type {CapRole} */ (role)] ?? 0
}

/**
 * @param {{
 *   isSuperadmin?: boolean,
 *   isAdmin?: boolean,
 *   canPolicyEdit?: boolean,
 *   canAuditRead?: boolean,
 *   roles?: string[],
 * }} access
 * @returns {CapRole | ''}
 */
export function effectiveRole(access) {
  if (access?.isSuperadmin || access?.roles?.includes('superadmin')) return 'superadmin'
  if (access?.isAdmin || access?.roles?.includes('admin')) return 'admin'
  if (access?.canPolicyEdit || access?.roles?.includes('policy_editor')) return 'policy_editor'
  if (access?.canAuditRead || access?.roles?.includes('auditor')) return 'auditor'
  return ''
}

/**
 * @typedef {{ minRole: CapRole, module?: string | null, page?: string }} ActionSpec
 */

/** @type {Record<string, ActionSpec>} */
export const ACTIONS = {
  'alerts.acknowledge': { minRole: 'admin', module: null },
  'protect.testSite': { minRole: 'policy_editor', module: null, page: '/test-site' },
  'protect.testSiteAgain': { minRole: 'policy_editor', module: null, page: '/test-site' },
  'overview.continueSetup': { minRole: 'superadmin', module: null, page: '/setup' },
  'accessRequests.decide': { minRole: 'policy_editor', module: null, page: '/access-requests' },
  'computers.cancelEnrolmentCode': { minRole: 'admin', module: null, page: '/computers' },
  'investigate.seeCases': { minRole: 'auditor', module: 'onestory', page: '/cases' },
  'investigate.activityLink': { minRole: 'auditor', module: null, page: '/activity' },
  'directory.syncStatus': { minRole: 'directory_reader', module: null, page: '/directory' },
}

/** Pages: minimum role to open (typed URL). directory_reader is treated as policy_editor floor. */
/** @type {Record<string, { minRole: CapRole | 'directory_reader' | 'policy_view' | 'appeals_view' | 'audit_reader', module?: string | null, askRole?: string }>} */
export const PAGES = {
  '/test-site': { minRole: 'policy_editor', askRole: 'policy editor' },
  '/rules': { minRole: 'policy_view', askRole: 'policy editor or auditor' },
  '/access-requests': { minRole: 'appeals_view', askRole: 'policy editor or auditor' },
  '/categories': { minRole: 'policy_editor', askRole: 'policy editor' },
  '/activity': { minRole: 'audit_reader', askRole: 'auditor' },
  '/cases': { minRole: 'audit_reader', module: 'onestory', askRole: 'auditor' },
  '/setup': { minRole: 'superadmin', askRole: 'superadmin' },
  '/backup': { minRole: 'admin', askRole: 'admin' },
  '/computers': { minRole: 'directory_reader', askRole: 'admin' },
}

/**
 * API routes the capability map owns; mirrored in sidecar/tests/test_sidecar_route_contract_x4.py.
 * @type {Array<[string, string, CapRole]>}
 */
export const CAPABILITY_API_ROUTES = [
  ['POST', '/admin/classify/test', 'policy_editor'],
  ['GET', '/admin/notifications/preferences', 'auditor'],
  ['PUT', '/admin/notifications/preferences', 'auditor'],
  ['POST', '/admin/notifications/inbox/{item_id}/ack', 'admin'],
  ['GET', '/admin/endpoints/enrollment-codes', 'admin'],
  ['DELETE', '/admin/endpoints/enrollment-codes/{code_id}', 'admin'],
  ['GET', '/admin/endpoints/rollout', 'admin'],
]

/**
 * @param {{ isSuperadmin?: boolean, isAdmin?: boolean, canPolicyEdit?: boolean, canAuditRead?: boolean, roles?: string[] }} access
 * @param {string} minRole
 */
export function roleSatisfies(access, minRole) {
  if (minRole === 'superadmin') return Boolean(access?.isSuperadmin)
  if (minRole === 'admin') return Boolean(access?.isAdmin || access?.isSuperadmin)
  if (minRole === 'policy_editor' || minRole === 'policy_view') {
    return Boolean(access?.canPolicyEdit || access?.canAuditRead || access?.isAdmin || access?.isSuperadmin)
  }
  if (minRole === 'appeals_view') {
    return Boolean(access?.canPolicyEdit || access?.canAuditRead || access?.isAdmin || access?.isSuperadmin)
  }
  if (minRole === 'soc_reader') {
    return Boolean(
      access?.canSocRead ||
        access?.canAuditRead ||
        access?.isSocAnalyst ||
        access?.isAdmin ||
        access?.isSuperadmin,
    )
  }
  if (minRole === 'audit_reader') {
    return Boolean(access?.canAuditRead || access?.isAdmin || access?.isSuperadmin)
  }
  if (minRole === 'auditor') {
    // Server require_role("auditor"): elevated | auditor | policy_editor (not soc).
    return Boolean(
      access?.canAuditRead || access?.canPolicyEdit || access?.isAdmin || access?.isSuperadmin,
    )
  }
  if (minRole === 'directory_reader') {
    return Boolean(access?.canAuditRead || access?.canPolicyEdit || access?.isAdmin || access?.isSuperadmin)
  }
  const have = effectiveRole(access)
  if (!have) return false
  // For named CapRole floors used by ACTIONS
  if (minRole === 'policy_editor') return roleRank(have) >= roleRank('policy_editor')
  return roleRank(have) >= roleRank(/** @type {CapRole} */ (minRole))
}

/**
 * Module on for this edition answer (same shape as editionNav LITE/COMMUNITY).
 * @param {string | null | undefined} moduleId
 * @param {{ modules?: Record<string, boolean> } | null | undefined} edition
 */
export function moduleOn(moduleId, edition) {
  if (!moduleId) return true
  if (!edition?.modules) return true
  return Boolean(edition.modules[moduleId])
}

/**
 * @param {{ isSuperadmin?: boolean, isAdmin?: boolean, canPolicyEdit?: boolean, canAuditRead?: boolean, roles?: string[] }} access
 * @param {string} actionId
 * @param {{ modules?: Record<string, boolean> } | null | undefined} [edition]
 */
export function canPerform(access, actionId, edition = null) {
  const spec = ACTIONS[actionId]
  if (!spec) return false
  if (!moduleOn(spec.module, edition)) return false
  if (spec.minRole === 'auditor' || actionId === 'investigate.activityLink' || actionId === 'investigate.seeCases') {
    // Activity / cases: auditor-class or soc_analyst (policy editors excluded by ruling C-2).
    const ok =
      access?.canAuditRead ||
      access?.canSocRead ||
      access?.isSocAnalyst ||
      access?.isAdmin ||
      access?.isSuperadmin
    if (!ok) return false
    if (actionId === 'investigate.seeCases') return moduleOn('onestory', edition)
    return true
  }
  if (spec.minRole === 'policy_editor') {
    return Boolean(access?.canPolicyEdit || access?.isAdmin || access?.isSuperadmin)
  }
  if (spec.minRole === 'admin') return Boolean(access?.isAdmin || access?.isSuperadmin)
  if (spec.minRole === 'superadmin') return Boolean(access?.isSuperadmin)
  return roleSatisfies(access, spec.minRole)
}

/**
 * @param {{ isSuperadmin?: boolean, isAdmin?: boolean, canPolicyEdit?: boolean, canAuditRead?: boolean, roles?: string[] }} access
 * @param {{ modules?: Record<string, boolean> } | null | undefined} edition
 * @returns {string[]}
 */
export function visibleActionIds(access, edition = null) {
  return Object.keys(ACTIONS).filter((id) => canPerform(access, id, edition))
}

/**
 * Human ask-role label for O08.
 * @param {string} need
 */
export function askRoleForNeed(need) {
  if (need === 'superadmin') return 'a superadmin'
  if (need === 'admin') return 'an admin'
  if (need === 'policy_editor') return 'a policy editor'
  if (need === 'policy_view' || need === 'appeals_view' || need === 'directory_reader' || need === 'identity_hub') {
    return 'a policy editor or auditor'
  }
  if (need === 'audit_reader') return 'an auditor'
  if (need === 'auditor') return 'a policy editor or auditor'
  if (need === 'soc_reader') return 'an auditor or SOC analyst'
  if (need === 'activity_read') return 'an auditor, SOC analyst, or helpdesk technician'
  if (need === 'admin_or_soc') return 'an admin or SOC analyst'
  if (need === 'console') return 'an admin for a console role'
  if (need === 'noc_view') return 'an admin or auditor'
  if (need === 'role_views') return 'an admin, auditor, SOC analyst, or helpdesk technician'
  return 'an admin'
}

/**
 * @param {{ roles?: string[], isSuperadmin?: boolean, isAdmin?: boolean, canPolicyEdit?: boolean, canAuditRead?: boolean, isSocAnalyst?: boolean }} access
 */
export function roleLabel(access) {
  const r = effectiveRole(access)
  if (r === 'superadmin') return 'superadmin'
  if (r === 'admin') return 'admin'
  if (r === 'policy_editor') return 'policy editor'
  if (access?.isSocAnalyst || access?.roles?.includes('soc_analyst')) {
    if (!access?.roles?.includes('auditor') && !access?.isAdmin && !access?.isSuperadmin) {
      return 'SOC analyst'
    }
  }
  if (access?.isHelpdesk || access?.roles?.includes('helpdesk')) {
    if (!access?.roles?.includes('auditor') && !access?.isAdmin && !access?.isSuperadmin) {
      return 'helpdesk'
    }
  }
  if (r === 'auditor') return 'auditor'
  return 'unknown'
}
