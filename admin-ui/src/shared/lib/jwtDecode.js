/**
 * Decode JWT payload (no signature verification — server validates).
 * @param {string} token
 * @returns {Record<string, unknown> | null}
 */
export function decodeJwtPayload(token) {
  if (!token || typeof token !== 'string') return null
  const parts = token.split('.')
  if (parts.length < 2) return null
  try {
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/')
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
    const json = atob(padded)
    return JSON.parse(json)
  } catch {
    return null
  }
}

/**
 * Extract role names from a JWT (`roles` claim or Keycloak `realm_access.roles`).
 * @param {string} token
 * @returns {string[]}
 */
export function rolesFromToken(token) {
  const p = decodeJwtPayload(token)
  if (!p) return []
  const r = p.roles
  if (Array.isArray(r)) return r.map(String)
  if (typeof r === 'string' && r.trim()) return [r.trim()]
  const realmRoles = p.realm_access?.roles
  if (Array.isArray(realmRoles)) return realmRoles.map(String)
  return []
}
