import { describe, expect, it } from 'vitest'
import { protectRedirectTarget } from './redirects.js'

describe('protectRedirectTarget', () => {
  it('maps bulk and sni query views', () => {
    expect(protectRedirectTarget('/policies', 'view=bulk&q=foo')).toBe('/rules?import=1&q=foo')
    expect(protectRedirectTarget('/policies', 'view=sni')).toBe('/rules?filter=sni')
  })

  it('merges wildcards and appeals', () => {
    expect(protectRedirectTarget('/wildcards', 'tab=active')).toBe('/access-requests?tab=approved')
    expect(protectRedirectTarget('/appeals')).toBe('/access-requests')
  })

  it('points test URL at test site', () => {
    expect(protectRedirectTarget('/tools/test-url')).toBe('/test-site')
  })
})
