import { describe, expect, it } from 'vitest'
import { isProtectLocaleValueAllowlisted } from './protect-locale-allowlist.js'

// CTO ruling W8 SLICE 13 TEST CHANGES, P3: mutation proofs for the two new allowlist rules.
describe('protect locale allowlist (P3)', () => {
  it('exempts values made only of placeholders joined by ·, + or spaces', () => {
    expect(isProtectLocaleValueAllowlisted('rules.whichWins.exampleTag', '{{who}} · {{target}} · {{verdict}}')).toBe(true)
    expect(isProtectLocaleValueAllowlisted('rules.appliesToMore', '{{first}} +{{count}}')).toBe(true)
  })
  it('still flags a copied en value that has words between placeholders', () => {
    expect(isProtectLocaleValueAllowlisted('rules.whichWins.exampleTag', '{{who}} to {{target}}')).toBe(false)
  })
  it('allows "site" only at rules.whichWins.tag.site, by key path', () => {
    expect(isProtectLocaleValueAllowlisted('rules.whichWins.tag.site', 'site')).toBe(true)
    expect(isProtectLocaleValueAllowlisted('rules.whichWins.tag.person', 'site')).toBe(false)
  })
})
