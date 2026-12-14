import { describe, expect, it } from 'vitest'
import { investigateRedirectTarget } from './lib/redirects.js'

describe('investigate legacy redirects', () => {
  it('redirects traffic and audit', () => {
    expect(investigateRedirectTarget('/traffic', 'tab=live&q=abc')).toBe('/activity?q=abc')
    expect(investigateRedirectTarget('/audit')).toBe('/admin-changes')
  })
})
