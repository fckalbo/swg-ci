import { describe, expect, it } from 'vitest'
import { ruleMatchesFilter, ruleMatchesSearch } from './ruleFilters.js'

describe('ruleFilters', () => {
  it('matches active filter buckets', () => {
    expect(ruleMatchesFilter({ kind: 'allow', domain: 'a.com' }, new Set(['allow']))).toBe(true)
    expect(ruleMatchesFilter({ kind: 'override', domain: 'a.com' }, new Set(['allow']))).toBe(false)
    expect(ruleMatchesFilter({ kind: 'sni', domain: 'a.com' }, new Set(['sni']))).toBe(true)
  })

  it('searches host substrings', () => {
    expect(ruleMatchesSearch('foo', { domain: 'bar.foo.com' })).toBe(true)
    expect(ruleMatchesSearch('zzz', { domain: 'bar.foo.com' })).toBe(false)
  })
})
