import { activityReadUi, consoleGate } from '../consoleRoles.js'

/** @typedef {import('../navConfig.js').NavAccess} NavAccess */

export const always = () => true
export const policy = (a) => a.canAuditRead || a.canPolicyEdit
export const admin = (a) => a.isAdmin
export const audit = (a) => a.canAuditRead
export const adminOrAudit = (a) => a.isAdmin || a.canAuditRead
/** Activity / Logs / Cases (server ``soc_reader``): auditor-class or soc_analyst. */
export const socReader = (a) => Boolean(a.canAuditRead || a.isSocAnalyst || a.canSocRead)
/** W4-H: Activity (server ``activity_read``, minus policy_editor alone: ruling C-2) — soc_reader ∨ helpdesk. */
export const activityRead = (a) => activityReadUi(a)
/** W4-H: Computers (server ``endpoint_reader``) — admin/auditor ∨ helpdesk. */
export const endpointReader = (a) => Boolean(a.isAdmin || a.canAuditRead || a.isHelpdesk || a.canHelpdesk)
/** W4-H: Access requests (server ``appeals_read``) — policy/auditor ∨ helpdesk. */
export const appealsView = (a) => Boolean(a.canAuditRead || a.canPolicyEdit || a.isHelpdesk || a.canHelpdesk)
/** Any console role (server ``console``); the server scopes what each role sees. */
export const consoleRole = (a) => consoleGate(a)
/** Safe browser history: admin or soc_analyst (server ``admin_or_soc``). */
export const adminOrSoc = (a) => Boolean(a.isAdmin || a.isSocAnalyst || a.canSafeBrowserRead)

/**
 * @param {string} to
 * @param {string} labelKey
 * @param {string} fallback
 * @param {(access: NavAccess) => boolean} visible
 * @param {{ module?: string, end?: boolean, advanced?: boolean, badge?: string, showWhenOff?: boolean }} [extra]
 *   `module`: registry module id (config/modules/registry.yaml). The page is hidden when the
 *   edition does not have it (founder decision D3). Empty means core.
 *   `showWhenOff`: stay visible when the module is off but the edition can have it.
 */
export function item(to, labelKey, fallback, visible, extra = {}) {
  return {
    to,
    labelKey,
    fallback,
    visible,
    module: extra.module || '',
    end: Boolean(extra.end),
    advanced: Boolean(extra.advanced),
    badge: extra.badge || '',
    showWhenOff: Boolean(extra.showWhenOff),
  }
}
