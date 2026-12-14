/** @typedef {import('../navConfig.js').NavAccess} NavAccess */

export const always = () => true
export const policy = (a) => a.canAuditRead || a.canPolicyEdit
export const admin = (a) => a.isAdmin
export const audit = (a) => a.canAuditRead
export const adminOrAudit = (a) => a.isAdmin || a.canAuditRead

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
