/** Session-authenticated alias — admin JWT/cookie, not Wasm `aud=swg-classify`. */
export const TEST_URL_CANARY_PATH = '/admin/classify/test-canary'
export const CLASSIFY_DATAPLANE_PATH = '/classify'

/** Ensure a scheme is present for display. @param {string} raw */
export function normalizeTestUrl(raw) {
  const t = (raw || '').trim()
  if (!t) return ''
  if (/^https?:\/\//i.test(t)) return t
  return `https://${t}`
}

/**
 * Build the Test URL probe. Always GET the admin canary — never POST /classify
 * with an admin session or OIDC token (B7 audience split → 401).
 * @param {{ urlInput: string, isAuthenticated: boolean }} args
 */
export function buildTestUrlCanaryRequest({ urlInput, isAuthenticated }) {
  const displayUrl = normalizeTestUrl(urlInput)
  if (!displayUrl) {
    return { ok: false, error: 'empty' }
  }
  if (!isAuthenticated) {
    return { ok: false, error: 'auth' }
  }
  return {
    ok: true,
    method: 'GET',
    path: TEST_URL_CANARY_PATH,
    displayUrl,
  }
}
