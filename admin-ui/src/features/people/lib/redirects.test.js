import { describe, expect, it } from 'vitest'
import { peopleRedirectTarget } from './redirects.js'

describe('peopleRedirectTarget', () => {
  it('maps legacy identity paths', () => {
    expect(peopleRedirectTarget('/identity/ldap')).toBe('/directory?tab=connection')
    expect(peopleRedirectTarget('/identity/directory-users')).toBe('/directory?tab=people')
  })
  it('rewrites legacy directory tab query params', () => {
    expect(peopleRedirectTarget('/directory', '?tab=configuration')).toBe('/directory?tab=connection')
    expect(peopleRedirectTarget('/directory', '?tab=users')).toBe('/directory?tab=people')
  })
})
