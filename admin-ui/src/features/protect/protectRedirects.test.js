import { describe, expect, it } from 'vitest'
import { RULE_FILTER_IDS } from './lib/ruleFilters.js'
import { validateRuleDomain, stripRuleInput } from './lib/domainInput.js'

describe('protect domain helpers', () => {
  it('exposes default rule filters', () => {
    expect(RULE_FILTER_IDS).toContain('allow')
    expect(RULE_FILTER_IDS).toContain('forced')
  })

  it('validates policy domains', () => {
    expect(validateRuleDomain('api.example.com').ok).toBe(true)
    expect(validateRuleDomain('http://bad').ok).toBe(false)
    expect(stripRuleInput('https://vendor.example.com/path')).toBe('vendor.example.com')
  })
})
