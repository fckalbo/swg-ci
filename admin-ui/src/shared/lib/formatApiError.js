/**
 * Normalize Axios / FastAPI error payloads into a user-visible string.
 * Handles string bodies, `{ detail: string }`, validation `{ detail: [{ msg }] }`,
 * and honesty objects `{ detail: { error, honesty } }` (avoids `[object Object]`).
 */

/**
 * @param {unknown} detail
 * @returns {string}
 */
function formatDetailObject(detail) {
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return ''
  const d = /** @type {Record<string, unknown>} */ (detail)
  const honesty = d.honesty ?? d.message ?? d.hint
  const code = d.error ?? d.code ?? d.status
  if (honesty && code) return `${String(code)}: ${String(honesty)}`
  if (honesty) return String(honesty)
  if (code) return String(code)
  try {
    return JSON.stringify(d)
  } catch {
    return 'Request failed'
  }
}

/**
 * @param {unknown} err Axios or fetch error with optional `response.data`
 * @returns {string}
 */
export function formatApiError(err) {
  const d = err?.response?.data
  if (typeof d === 'string') return d
  if (d?.detail != null) {
    const det = d.detail
    if (Array.isArray(det)) {
      return det
        .map((x) => x.msg ?? (formatDetailObject(x) || JSON.stringify(x)))
        .join(', ')
    }
    if (det && typeof det === 'object') {
      return formatDetailObject(det) || 'Request failed'
    }
    return String(det)
  }
  return err?.message || 'Request failed'
}

/**
 * Extract honesty / FF-off tone for Alert / HonestyBadge surfaces.
 * @param {unknown} err
 * @returns {{ code: string, honesty: string, tone: 'warn' | 'bad' | 'idle' } | null}
 */
export function apiErrorHonesty(err) {
  const det = err?.response?.data?.detail
  if (!det || typeof det !== 'object' || Array.isArray(det)) return null
  const code = String(det.error ?? det.code ?? '')
  const honesty = String(det.honesty ?? det.message ?? '')
  if (!code && !honesty) return null
  const soft = ['not_configured', 'ff_off', 'disabled', 'off'].includes(code.toLowerCase())
  return {
    code,
    honesty: honesty || formatApiError(err),
    tone: soft ? 'warn' : 'bad',
  }
}
