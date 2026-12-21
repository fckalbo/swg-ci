import { consoleGate } from '@/app/consoleRoles.js'
import { DEFAULT_VIEW_PRIORITY, ROLE_VIEWS, ROLE_VIEW_IDS } from './catalog.js'

/**
 * @typedef {{
 *   roles?: string[],
 *   isSuperadmin?: boolean,
 *   isAdmin?: boolean,
 *   isSocAnalyst?: boolean,
 *   isHelpdesk?: boolean,
 *   canAuditRead?: boolean,
 *   canPolicyEdit?: boolean,
 *   canSocRead?: boolean,
 * }} RoleViewAuth
 */

/**
 * Whether the session satisfies a tile/API gate (mirrors sidecar rbac / overview honesty).
 * @param {RoleViewAuth} auth
 * @param {import('./catalog.js').TileGate} gate
 */
export function authSatisfiesGate(auth, gate) {
  const roles = new Set((auth?.roles || []).map((r) => String(r).trim()).filter(Boolean))
  const elevated = Boolean(auth?.isAdmin || auth?.isSuperadmin || roles.has('admin') || roles.has('superadmin'))
  const auditor = Boolean(auth?.canAuditRead || roles.has('auditor'))
  const policy = Boolean(auth?.canPolicyEdit || roles.has('policy_editor'))
  const soc = Boolean(auth?.isSocAnalyst || roles.has('soc_analyst'))
  const helpdesk = Boolean(auth?.isHelpdesk || roles.has('helpdesk'))

  if (gate === 'session') return elevated || auditor || policy || soc || helpdesk || roles.size > 0
  // Server require_role("console") (auth.CONSOLE_ROLES); the route scopes what each role sees.
  if (gate === 'console') {
    return consoleGate({ isAdmin: elevated, canAuditRead: auditor, canPolicyEdit: policy, isSocAnalyst: soc, isHelpdesk: helpdesk })
  }
  // Server require_role("activity_read") (rbac.py): soc_reader roles or helpdesk.
  if (gate === 'activity_read') return elevated || auditor || policy || soc || helpdesk
  if (gate === 'superadmin') return Boolean(auth?.isSuperadmin || roles.has('superadmin'))
  if (gate === 'admin') return elevated
  if (gate === 'audit_reader') return elevated || auditor
  if (gate === 'auditor') return elevated || auditor || policy
  if (gate === 'soc_reader') return elevated || auditor || policy || soc
  if (gate === 'admin_or_soc') return elevated || soc
  // rbac.py: endpoint_reader = elevated | auditor | helpdesk; appeals_read = elevated | auditor | policy_editor | helpdesk.
  if (gate === 'endpoint_reader') return elevated || Boolean(roles.has('auditor')) || helpdesk
  if (gate === 'appeals_read') return elevated || Boolean(roles.has('auditor')) || Boolean(roles.has('policy_editor')) || helpdesk
  return false
}

/**
 * Which landing views this session may open.
 * @param {RoleViewAuth} auth
 * @returns {import('./catalog.js').RoleViewId[]}
 */
export function viewsForAuth(auth) {
  const roles = new Set((auth?.roles || []).map((r) => String(r).trim()).filter(Boolean))
  const elevated = Boolean(auth?.isAdmin || auth?.isSuperadmin || roles.has('admin') || roles.has('superadmin'))
  const auditor = Boolean(auth?.canAuditRead || roles.has('auditor'))
  const soc = Boolean(auth?.isSocAnalyst || roles.has('soc_analyst'))
  const helpdesk = Boolean(auth?.isHelpdesk || roles.has('helpdesk'))

  /** @type {import('./catalog.js').RoleViewId[]} */
  const out = []
  if (auditor || elevated) out.push('noc')
  if (soc || elevated) out.push('soc')
  if (elevated) out.push('systems')
  if (auditor || elevated) out.push('auditor')
  if (helpdesk) out.push('technician')
  if (elevated) out.push('manager')
  return ROLE_VIEW_IDS.filter((id) => out.includes(id))
}

/**
 * @param {RoleViewAuth} auth
 * @param {import('./catalog.js').RoleViewId | null | undefined} preferred
 * @returns {import('./catalog.js').RoleViewId | null}
 */
export function defaultViewForAuth(auth, preferred) {
  const allowed = viewsForAuth(auth)
  if (!allowed.length) return null
  if (preferred && allowed.includes(preferred)) return preferred
  for (const id of DEFAULT_VIEW_PRIORITY) {
    if (allowed.includes(id)) return id
  }
  return allowed[0]
}

/**
 * Tiles the session may show for a view (gate-filtered). notMeasured tiles stay visible.
 * @param {RoleViewAuth} auth
 * @param {import('./catalog.js').RoleViewId} viewId
 */
export function tilesForView(auth, viewId) {
  const view = ROLE_VIEWS[viewId]
  if (!view) return []
  return view.tiles.filter((tile) => {
    if (tile.notMeasured) return true
    if (!tile.api) return false
    return authSatisfiesGate(auth, tile.api.gate)
  })
}
