/**
 * Y04 — block gateway root switch while PCs are stale or unknown.
 * @param {{ stale?: number, unknown?: number }} endpoints
 */
export function isCertSwitchBlocked(endpoints = {}) {
  return Number(endpoints.stale ?? 0) + Number(endpoints.unknown ?? 0) > 0
}
