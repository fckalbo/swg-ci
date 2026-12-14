import { loginRequest } from './authApi.js'

export const CLASSIFY_AUDIENCE = 'swg-classify'

/**
 * Wave A session refresh via existing_jwt. Reject classify-audience tokens.
 * @param {{ existingJwt?: string, audience?: string }} args
 */
export function buildSessionRefreshBody({ existingJwt, audience } = {}) {
  const tok = String(existingJwt || '').trim()
  if (!tok) return { ok: false, error: 'missing' }
  if (audience === CLASSIFY_AUDIENCE) return { ok: false, error: 'classify_audience' }
  return { ok: true, body: { existing_jwt: tok } }
}

/** @param {{ existingJwt?: string, audience?: string }} args */
export async function refreshSession(args) {
  const built = buildSessionRefreshBody(args)
  if (!built.ok) return built
  const data = await loginRequest(built.body)
  return { ok: true, data }
}
