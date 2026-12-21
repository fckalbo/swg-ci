/**
 * Classify console sign-in / enrolment API errors for the Admin UI.
 * Never logs secrets, codes or tokens.
 */

/** @param {unknown} err */
export function responseData(err) {
  return err && typeof err === 'object' && 'response' in err ? err.response?.data : undefined
}

/** @param {unknown} err */
export function responseStatus(err) {
  return err && typeof err === 'object' && 'response' in err ? err.response?.status : undefined
}

/** @param {unknown} err */
export function responseHeaders(err) {
  return err && typeof err === 'object' && 'response' in err ? err.response?.headers : undefined
}

/** @param {unknown} data */
export function detailOf(data) {
  if (!data || typeof data !== 'object') return ''
  const d = /** @type {{ detail?: unknown }} */ (data).detail
  if (typeof d === 'string') return d
  if (d && typeof d === 'object' && typeof /** @type {{ msg?: string }} */ (d).msg === 'string') {
    return /** @type {{ msg: string }} */ (d).msg
  }
  return ''
}

/**
 * @param {unknown} err
 * @returns {{
 *   kind: 'totp_required' | 'totp_enrollment_required' | 'password_change_required' |
 *     'throttled' | 'second_step_unavailable' | 'account_store_unavailable' | 'invalid_code' |
 *     'locked' | 'other',
 *   detail: string,
 *   enrollmentToken?: string,
 *   passwordChanged?: boolean,
 *   retryAfterSeconds?: number,
 *   clockNotSynchronised?: boolean,
 *   status?: number,
 * }}
 */
export function classifyAuthError(err) {
  const status = responseStatus(err)
  const data = responseData(err)
  const detail = detailOf(data)
  const headers = responseHeaders(err) || {}
  const retryRaw = headers['retry-after'] ?? headers['Retry-After']
  const retryAfterSeconds = retryRaw != null && String(retryRaw).trim() !== '' ? Number(retryRaw) : undefined

  if (detail === 'totp_required') {
    return { kind: 'totp_required', detail, status }
  }
  if (detail === 'totp_enrollment_required') {
    const token =
      data && typeof data === 'object' && typeof /** @type {{ enrollment_token?: string }} */ (data).enrollment_token === 'string'
        ? /** @type {{ enrollment_token: string }} */ (data).enrollment_token
        : ''
    const passwordChanged = Boolean(
      data && typeof data === 'object' && /** @type {{ password_changed?: boolean }} */ (data).password_changed,
    )
    return {
      kind: 'totp_enrollment_required',
      detail,
      enrollmentToken: token || undefined,
      passwordChanged,
      status,
    }
  }
  if (detail === 'password_change_required') {
    return { kind: 'password_change_required', detail, status }
  }
  if (status === 429 || detail.toLowerCase().includes('too many failed')) {
    return {
      kind: 'throttled',
      detail: detail || 'Too many failed sign-ins from this address; try again later',
      retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
      status: status || 429,
    }
  }
  if (
    status === 503 &&
    (detail.includes('second step cannot be checked') || detail.includes('authenticator secrets cannot be unwrapped'))
  ) {
    return { kind: 'second_step_unavailable', detail, status }
  }
  if (
    status === 503 &&
    (detail.toLowerCase().includes('account store') ||
      detail.toLowerCase().includes('authentication store') ||
      detail.toLowerCase().includes('session store') ||
      detail.toLowerCase().includes('rate limit temporarily'))
  ) {
    return { kind: 'account_store_unavailable', detail, status }
  }
  if (detail === 'Invalid one-time code' || detail.toLowerCase().includes('invalid one-time')) {
    // LABA-14: only an explicit false from the server (Health's clock state) adds the clock hint.
    const clockNotSynchronised = Boolean(
      data && typeof data === 'object' && /** @type {{ clock_synchronised?: unknown }} */ (data).clock_synchronised === false,
    )
    return { kind: 'invalid_code', detail, status, clockNotSynchronised }
  }
  if (detail === 'Account is locked' || detail.toLowerCase().includes('locked')) {
    return { kind: 'locked', detail, status }
  }
  return { kind: 'other', detail: detail || (err instanceof Error ? err.message : ''), status }
}

/** Format a Retry-After wait for display. @param {number | undefined} seconds */
export function formatRetryAfter(seconds) {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return ''
  const s = Math.ceil(seconds)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  const rem = s % 60
  return rem ? `${m}m ${rem}s` : `${m}m`
}
