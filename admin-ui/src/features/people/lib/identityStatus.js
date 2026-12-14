/**
 * Identity badge follows last Keycloak admin sync, not "LDAP fields exist".
 * @param {{ configured?: boolean, detail?: string, lastSyncOk?: boolean|null, keycloakAdminOk?: boolean|null }} s
 */
export function identityLdapBadge(s = {}) {
  const detail = String(s.detail || '')
  if (s.keycloakAdminOk === false || /KEYCLOAK_ADMIN|not set|not configured|503/i.test(detail)) {
    return 'degraded'
  }
  if (s.lastSyncOk === false) return 'degraded'
  if (s.configured) return 'connected'
  return 'unconfigured'
}

/**
 * Map identityLdapBadge → HonestyBadge tone (never "Protected" / "Fully secure").
 * @param {'connected'|'degraded'|'unconfigured'|string} badge
 * @returns {'ok'|'warn'|'idle'}
 */
export function identityBadgeTone(badge) {
  if (badge === 'connected') return 'ok'
  if (badge === 'degraded') return 'warn'
  return 'idle'
}
