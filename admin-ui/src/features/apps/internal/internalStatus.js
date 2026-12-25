/**
 * Map ZTNA/ACCESS status payload to console words.
 * Never treat process status=ok as ACCESS enforced.
 */

/**
 * @param {object|null|undefined} data — GET /api/v1/ztna/status body
 * @returns {'enforced'|'reporting_only'|'not_available'|'domain_acl'}
 */
export function accessStatusFromZtna(data) {
  if (!data || typeof data !== 'object') return 'not_available'
  if (data.configured === false || data.status === 'not_configured') return 'not_available'
  if (data.access_enforced === true || data.access_status === 'enforced') return 'enforced'
  const reasons = Array.isArray(data.access_reasons) ? data.access_reasons : []
  if (reasons.includes('domain_acl') || data.access_status === 'domain_acl') return 'domain_acl'
  if (data.access_status === 'not_available') return 'not_available'
  // status=ok alone must never become enforced
  return 'reporting_only'
}

/**
 * @param {object|null|undefined} data
 * @param {(key: string, opts?: object) => string} t — i18n t from apps namespace
 */
export function internalStatusMessage(data, t) {
  const status = accessStatusFromZtna(data)
  if (status === 'enforced') return t('internal.statusEnforced')
  if (status === 'domain_acl') return t('internal.statusDomainAcl')
  if (status === 'not_available') return t('internal.statusNotAvailable')
  return t('internal.statusNotEnforced')
}

/**
 * Short A3 revoke bound copy including sync-held when active.
 * When sync_held was not read (null/undefined), say "not known" — never claim a sync ceiling.
 * @param {object|null|undefined} data
 * @param {(key: string, opts?: object) => string} t
 */
export function revokeBoundMessage(data, t) {
  const bound = data?.revoke_bound_seconds || {}
  const syncSec = Number(bound.sync)
  const minutes = Number.isFinite(syncSec) && syncSec > 0 ? Math.round(syncSec / 60) : 15
  if (bound.sync_held === true) {
    return t('internal.revokeBoundHeld', { minutes })
  }
  // Unread / unknown must not pretend sync_held is false (CTO P2).
  if (bound.sync_held !== false) {
    return t('internal.revokeBoundUnknown')
  }
  // count picks the plural form (en one/other, ar six forms); the text shows {{minutes}} (ruling P4).
  return t('internal.revokeBound', { minutes, count: minutes })
}
