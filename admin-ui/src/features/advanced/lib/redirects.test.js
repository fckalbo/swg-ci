import { describe, expect, it } from 'vitest'
import { advancedRedirectTarget } from './redirects.js'

describe('advancedRedirectTarget', () => {
  it.each([
    ['/honesty', '/advanced/honesty'],
    ['/scripts', '/advanced/scripts'],
    ['/security/intel', '/advanced/intel'],
    ['/security/proxy-compliance', '/advanced/proxy-compliance'],
    ['/security/urlvet-pack', '/advanced/packs'],
    ['/security/mail-pack', '/advanced/packs'],
    ['/fleet/sites', '/advanced/sites'],
    ['/runbooks', '/advanced/runbooks'],
  ])('maps %s → %s', (from, to) => {
    expect(advancedRedirectTarget(from)).toBe(to)
  })
})
