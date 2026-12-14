/**
 * Normalize RBI overview/status payloads (Goblin contract + legacy capacity fields).
 * @param {Record<string, unknown> | null | undefined} raw
 */
export function normalizeRbiOverview(raw) {
  if (!raw || typeof raw !== 'object') {
    return {
      available: false,
      engine: 'goblin',
      filtered: false,
      maxSessions: null,
      active: 0,
      remaining: null,
      reason: null,
      defaultDurationMinutes: null,
      overflowAction: null,
    }
  }
  const maxRaw = raw.max_sessions ?? raw.maxSessions
  const maxSessions = typeof maxRaw === 'number' && Number.isFinite(maxRaw) ? maxRaw : null
  const activeRaw = raw.active ?? raw.active_sessions
  const active = typeof activeRaw === 'number' && Number.isFinite(activeRaw) ? activeRaw : 0
  const remRaw = raw.remaining ?? raw.remaining_capacity
  const remaining = typeof remRaw === 'number' && Number.isFinite(remRaw) ? remRaw : null
  const engine = typeof raw.engine === 'string' && raw.engine ? String(raw.engine) : 'goblin'
  const filtered = raw.filtered === true
  const reason = typeof raw.reason === 'string' && raw.reason.trim() ? String(raw.reason).trim() : null
  const down =
    raw.available === false ||
    raw.error === 'rbi_unavailable' ||
    (typeof raw.detail === 'object' && raw.detail && /** @type {Record<string, unknown>} */ (raw.detail).error === 'rbi_unavailable')
  const available = !down
  const defaultDurationMinutes =
    typeof raw.default_duration_minutes === 'number' && Number.isFinite(raw.default_duration_minutes)
      ? raw.default_duration_minutes
      : null
  const overflowAction = typeof raw.overflow_action === 'string' ? raw.overflow_action : null
  return {
    available,
    engine,
    filtered,
    maxSessions,
    active,
    remaining,
    reason,
    defaultDurationMinutes,
    overflowAction,
  }
}

/**
 * @param {Record<string, unknown> | null | undefined} session
 * @returns {string}
 */
export function rbiSessionId(session) {
  if (!session || typeof session !== 'object') return ''
  const id = session.rbi_session_id ?? session.rbiSessionId
  if (typeof id === 'string' && id.trim()) return id.trim()
  return ''
}

/**
 * @param {unknown} err Axios-like error from create session
 */
export function rbiApiErrorKind(err) {
  const status = err?.response?.status
  const detail = err?.response?.data?.detail
  const code =
    (detail && typeof detail === 'object' && !Array.isArray(detail) && (detail.error || detail.code)) ||
    err?.response?.data?.error
  if (status === 503 || code === 'rbi_unavailable') return 'unavailable'
  if (status === 429 || code === 'rbi_capacity') return 'capacity'
  if (status === 403 || code === 'rbi_forbidden') return 'forbidden'
  return 'generic'
}

/**
 * Extract capacity reason from a 429 body.
 * @param {unknown} err
 * @returns {string | null}
 */
export function rbiCapacityReason(err) {
  const detail = err?.response?.data?.detail
  if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
    const r = detail.reason ?? detail.honesty
    if (typeof r === 'string' && r.trim()) return r.trim()
  }
  return null
}