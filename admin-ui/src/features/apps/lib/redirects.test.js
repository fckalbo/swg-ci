import { describe, expect, it } from 'vitest'
import { appsRedirectTarget } from './redirects.js'

describe('appsRedirectTarget', () => {
  it('maps legacy access and CASB paths', () => {
    expect(appsRedirectTarget('/access/outside')).toBe('/apps/cloud')
    expect(appsRedirectTarget('/access/matrix')).toBe('/apps/who-can-reach-what')
    expect(appsRedirectTarget('/access/entitlements')).toBe('/apps/who-can-reach-what')
    expect(appsRedirectTarget('/security/casb')).toBe('/apps/cloud-rules')
    expect(appsRedirectTarget('/access/inside')).toBe('/apps/internal')
    expect(appsRedirectTarget('/access/systems')).toBe('/apps/internal')
    expect(appsRedirectTarget('/access/private-apps')).toBe('/apps/internal')
  })

  it('returns null for unknown paths', () => {
    expect(appsRedirectTarget('/apps/cloud')).toBeNull()
  })
})
