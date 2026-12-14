import { describe, expect, it } from 'vitest'
import { investigateRedirectTarget } from './redirects.js'

describe('investigateRedirectTarget', () => {
  it('maps traffic and security-activity to activity', () => {
    expect(investigateRedirectTarget('/traffic', 'tab=live')).toBe('/activity')
    expect(investigateRedirectTarget('/security-activity')).toBe('/activity')
  })
  it('maps audit to admin-changes', () => {
    expect(investigateRedirectTarget('/audit')).toBe('/admin-changes')
  })
})
