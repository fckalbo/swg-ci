/** Console password policy (matches sidecar `password_policy.py`). Shown before the admin types. */
export const PASSWORD_MIN_LENGTH = 12
export const PASSWORD_MAX_BYTES = 72

/**
 * Client-side length/bytes hints only — the sidecar still enforces the full policy.
 * @param {string} password
 * @param {string} [username]
 * @returns {string | null} translation key suffix under `passwordPolicy.*`, or null when length/bytes look ok
 */
export function passwordPolicyClientHint(password, username = '') {
  const p = String(password || '')
  if (p.length > 0 && p.length < PASSWORD_MIN_LENGTH) return 'tooShort'
  const bytes = new TextEncoder().encode(p).length
  if (bytes > PASSWORD_MAX_BYTES) return 'tooLong'
  const u = String(username || '').trim().toLowerCase()
  if (u && p.toLowerCase().includes(u)) return 'containsUsername'
  return null
}
