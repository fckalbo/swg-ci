import { api } from '@/shared/lib/api.js'

/** Cookie-session admin account lifecycle, console security and API tokens (W2-F). */

/** @param {string} username @param {{ new_password: string }} body */
export async function resetAdminPassword(username, body) {
  const { data } = await api.put(`/admin/users/${encodeURIComponent(username)}/password`, body)
  return data
}

/** @param {string} username @param {{ roles: string[] }} body */
export async function setAdminRoles(username, body) {
  const { data } = await api.put(`/admin/users/${encodeURIComponent(username)}/roles`, body)
  return data
}

/** @param {string} username @param {{ disabled: boolean }} body */
export async function setAdminDisabled(username, body) {
  const { data } = await api.put(`/admin/users/${encodeURIComponent(username)}/disabled`, body)
  return data
}

/**
 * Live customer metrics tokens (metrics_read) of one owner: they stop when the password is reset
 * (W9-2, one revoke list). @param {string} username
 * @returns {Promise<{ username: string, metrics_tokens: number }>}
 */
export async function getOwnerMetricsTokens(username) {
  const { data } = await api.get(`/admin/metrics-export/owner-tokens/${encodeURIComponent(username)}`)
  return data
}

/** @param {string} username */
export async function resetAdminSecondStep(username) {
  const { data } = await api.post(`/admin/users/${encodeURIComponent(username)}/totp-reset`)
  return data
}

export async function getConsoleSecurity() {
  const { data } = await api.get('/admin/console-security')
  return data
}

/**
 * @param {{
 *   two_step_signin_enabled: boolean,
 *   totp_code?: string,
 *   enrollment_totp_code?: string,
 * }} body
 */
export async function putConsoleSecurity(body) {
  const { data } = await api.put('/admin/console-security', body)
  return data
}

/** Server-minted pending authenticator secret for same-step enable. */
export async function beginConsoleSecurityEnrolment() {
  const { data } = await api.post('/admin/console-security/begin-enrolment')
  return data
}

/** After same-step enable: admin saved recovery codes → end must-acknowledge session. */
export async function acknowledgeConsoleSecurityRecovery() {
  const { data } = await api.post('/admin/console-security/acknowledge-recovery')
  return data
}

/**
 * Re-fetch recovery codes for a must-acknowledge session (F-152).
 * Server keeps them encrypted for ~10 minutes, same session only.
 * @returns {Promise<{ recovery_codes?: string[], must_acknowledge?: boolean }>}
 */
export async function getPendingConsoleSecurityRecovery() {
  const { data } = await api.get('/admin/console-security/pending-recovery')
  return data
}

/**
 * When pending codes expired under must-ack: create new codes after TOTP re-auth.
 * @param {{ totp_code: string }} body
 * @returns {Promise<{ recovery_codes?: string[], must_acknowledge?: boolean }>}
 */
export async function reissueConsoleSecurityRecovery(body) {
  const { data } = await api.post('/admin/console-security/reissue-recovery', body)
  return data
}

export async function listApiTokens() {
  const { data } = await api.get('/admin/api-tokens')
  return data
}

/**
 * @param {{ name: string, role: string, expires_in_days?: number }} body
 * @returns {Promise<{ token: string, token_id: string, prefix?: string, expires_at?: number, role?: string }>}
 */
export async function createApiToken(body) {
  const { data } = await api.post('/admin/api-tokens', body)
  return data
}

/** @param {{ token_id: string }} body */
export async function revokeApiToken(body) {
  const { data } = await api.post('/admin/api-tokens/revoke', body)
  return data
}
