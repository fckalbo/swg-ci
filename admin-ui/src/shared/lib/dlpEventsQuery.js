/** Matches sidecar `GET /api/v1/admin/dlp/events` Query(ge=1, le=200). */
export const DLP_EVENTS_LIMIT_MAX = 200
export const DLP_EVENTS_LIMIT_DEFAULT = 50

/**
 * Cap a DLP events `limit` so the Admin UI cannot 422 against the API contract.
 * @param {unknown} limit
 * @returns {number}
 */
export function capDlpEventsLimit(limit) {
  if (limit == null || limit === '') return DLP_EVENTS_LIMIT_DEFAULT
  const n = Number(limit)
  if (!Number.isFinite(n)) return DLP_EVENTS_LIMIT_DEFAULT
  return Math.min(DLP_EVENTS_LIMIT_MAX, Math.max(1, Math.trunc(n)))
}
