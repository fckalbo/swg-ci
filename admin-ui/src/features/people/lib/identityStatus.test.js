import { describe, expect, it } from 'vitest'
import { identityBadgeTone, identityLdapBadge } from './identityStatus.js'
// people domain copy — same behaviour as legacy identity helpers

describe('identityLdapBadge', () => {
  it('is connected only when configured and sync is not failed', () => {
    expect(identityLdapBadge({ configured: true, lastSyncOk: true })).toBe('connected')
  })

  it('is degraded on Keycloak admin 503 / sync fail', () => {
    expect(identityLdapBadge({ configured: true, detail: 'Keycloak admin is not set' })).toBe('degraded')
    expect(identityLdapBadge({ configured: true, lastSyncOk: false })).toBe('degraded')
    expect(identityLdapBadge({ configured: true, keycloakAdminOk: false })).toBe('degraded')
  })

  it('maps badge to honesty tone without protected language', () => {
    expect(identityBadgeTone('connected')).toBe('ok')
    expect(identityBadgeTone('degraded')).toBe('warn')
    expect(identityBadgeTone('unconfigured')).toBe('idle')
  })
})
