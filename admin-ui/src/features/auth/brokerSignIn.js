import axios from 'axios'
import { API_BASE_URL } from '@/shared/config/index.js'

/**
 * W9-4 company sign-in (Keycloak identity-provider brokering), console side.
 *
 * The sidecar owns both authorize parameters (`authorize` = {kc_idp_hint, max_age} on the public
 * GET /api/auth/broker-sign-in, ruling R2d). The console passes them to signinRedirect unchanged
 * and adds nothing. A malformed `authorize` starts no brokered sign-in: without max_age the
 * session cap would rest on the sidecar's auth_time check alone.
 */

const ALIAS_RE = /^[a-z][a-z0-9-]{1,30}[a-z0-9]$/

const bare = axios.create({
  baseURL: API_BASE_URL,
  timeout: 5_000,
  withCredentials: true,
})

/** @returns {Promise<object|null>} the public company sign-in state (never a secret) */
export async function getBrokerSignInState() {
  const { data } = await bare.get('/api/auth/broker-sign-in')
  return data && typeof data === 'object' ? data : null
}

/**
 * signinRedirect arguments for a brokered sign-in, or null when `authorize` is not usable.
 * @param {unknown} authorize
 * @returns {{ extraQueryParams: { kc_idp_hint: string }, max_age: number } | null}
 */
export function brokerRedirectArgs(authorize) {
  if (!authorize || typeof authorize !== 'object') return null
  const hint = /** @type {any} */ (authorize).kc_idp_hint
  const maxAge = /** @type {any} */ (authorize).max_age
  if (typeof hint !== 'string' || !ALIAS_RE.test(hint)) return null
  if (typeof maxAge !== 'number' || !Number.isInteger(maxAge) || maxAge <= 0) return null
  return { extraQueryParams: { kc_idp_hint: hint }, max_age: maxAge }
}

/**
 * What the sign-in page offers, or null for no company sign-in button.
 * @param {unknown} state GET /api/auth/broker-sign-in
 * @returns {{ label: string, authorize: object, reachable: boolean } | null}
 */
export function brokerSignInButton(state) {
  if (!state || typeof state !== 'object') return null
  const s = /** @type {any} */ (state)
  if (s.enabled !== true || !brokerRedirectArgs(s.authorize)) return null
  const label = typeof s.display_name === 'string' && s.display_name.trim() ? s.display_name.trim() : String(s.alias || '')
  return { label, authorize: s.authorize, reachable: s.reachable !== false }
}
