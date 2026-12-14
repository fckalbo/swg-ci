/**
 * Admin Changes trail verify states (W2-G). Names match sidecar verify_chain_report.
 * Banner policy matches ../handoff/reports/w2-g-rereview3.md truth table.
 */

/** @type {readonly string[]} */
export const AUDIT_TRAIL_STATES = Object.freeze([
  'empty',
  'unsigned',
  'key_missing',
  'intact',
  'head_lagging',
  'tampered',
  'other_key',
  'incomplete',
])

const BANNER = Object.freeze({
  empty: false,
  unsigned: true,
  key_missing: true,
  intact: false,
  head_lagging: true,
  tampered: true,
  other_key: true,
  incomplete: true,
})

/** @param {string} status */
export function auditTrailStatusKey(status) {
  return `health.auditTrail.${status}`
}

/** @param {string} status */
export function auditTrailRaisesBanner(status) {
  return BANNER[status] === true
}
