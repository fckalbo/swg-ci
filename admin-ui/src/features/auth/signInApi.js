import axios from 'axios'
import { API_BASE_URL } from '@/shared/config/index.js'

/**
 * Cookie-setting sign-in calls; never send or keep an Authorization header.
 * W2-E F-035: an account under attack answers after up to 30 s (progressive delay, never a
 * lock), so the request timeout must outlast it or the real admin could not sign in.
 */
const bare = axios.create({
  baseURL: API_BASE_URL,
  headers: { 'Content-Type': 'application/json' },
  timeout: 60_000,
  withCredentials: true,
})

/**
 * Local console sign-in (HttpOnly session cookie set by the sidecar).
 * @param {{ username: string, password: string, totp_code?: string, recovery_code?: string }} body
 * @returns {Promise<{ session?: boolean, user?: object, access_token?: string }>}
 */
export async function passwordLoginRequest(body) {
  const { data } = await bare.post('/api/auth/login', body)
  return data
}

/**
 * Start first enrolment after `totp_enrollment_required`.
 * @param {{ enrollment_token: string }} body
 * @returns {Promise<{ username?: string, secret?: string, otpauth_uri?: string }>}
 */
export async function totpEnrollRequest(body) {
  const { data } = await bare.post('/api/auth/totp/enroll', body)
  return data
}

/**
 * Confirm enrolment; returns recovery codes once + a completion token (no session cookie yet).
 * @param {{ enrollment_token: string, totp_code: string }} body
 * @returns {Promise<{ recovery_codes?: string[], completion_token?: string, username?: string }>}
 */
export async function totpConfirmEnrollmentRequest(body) {
  const { data } = await bare.post('/api/auth/totp/confirm-enrollment', body)
  return data
}

/**
 * After the admin saved recovery codes: issue the session cookie.
 * @param {{ completion_token: string }} body
 * @returns {Promise<{ session?: boolean, user?: object }>}
 */
export async function totpCompleteEnrollmentRequest(body) {
  const { data } = await bare.post('/api/auth/totp/complete-enrollment', body)
  return data
}

/**
 * Replace recovery codes (interactive session); requires a current one-time code.
 * @param {{ totp_code: string }} body
 * @returns {Promise<{ recovery_codes?: string[] }>}
 */
export async function totpRegenerateRecoveryRequest(body) {
  const { data } = await bare.post('/api/auth/totp/regenerate-recovery-codes', body)
  return data
}

/**
 * Forced password change after an admin reset (no prior session).
 * @param {{ username: string, current_password: string, new_password: string, totp_code?: string, recovery_code?: string }} body
 * @returns {Promise<{ session?: boolean, user?: object }>}
 */
export async function forcedPasswordChangeRequest(body) {
  const { data } = await bare.post('/api/auth/forced-password-change', body)
  return data
}

/**
 * Own password change (interactive session cookie). Uses the shared bare client so no Bearer is sent.
 * Prefer the authenticated `api` client from pages that already hold a session.
 * @param {{ current_password: string, new_password: string }} body
 */
export async function changeOwnPasswordRequest(body) {
  const { data } = await bare.put('/api/user/change-password', body)
  return data
}

/**
 * W2-E F-081: exchange the OIDC tokens once for the HttpOnly console session cookie.
 * They go in the body of this one request and are not stored in the browser. The sidecar keeps
 * the refresh token to re-check the SSO session with the IdP every 5 minutes (review P2-3).
 * @param {string} accessToken
 * @param {string} [refreshToken]
 * @returns {Promise<{ session?: boolean, expires_in?: number, user?: object }>}
 */
export async function ssoSessionRequest(accessToken, refreshToken) {
  const body = { access_token: accessToken }
  if (refreshToken) body.refresh_token = refreshToken
  const { data } = await bare.post('/api/auth/sso-session', body)
  return data
}
