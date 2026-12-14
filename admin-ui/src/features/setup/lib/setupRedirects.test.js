import { describe, expect, it } from 'vitest'
import { setupRedirectTarget } from './setupRedirects.js'

describe('setupRedirects', () => {
  it('redirects onboarding to setup', () => {
    expect(setupRedirectTarget('/onboarding')).toBe('/setup')
    expect(setupRedirectTarget('/onboarding', '?x=1')).toBe('/setup?x=1')
  })

  it('ignores other paths', () => {
    expect(setupRedirectTarget('/setup')).toBe(null)
  })
})
