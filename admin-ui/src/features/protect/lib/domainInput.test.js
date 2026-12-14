import { describe, expect, it } from 'vitest'
import { stripRuleInput, validateRuleDomain } from './domainInput.js'

describe('domainInput', () => {
  it('strips scheme and path', () => {
    expect(stripRuleInput('HTTPS://Example.COM/path?q=1')).toBe('example.com')
  })

  it('rejects empty and path-only input', () => {
    expect(validateRuleDomain('')).toEqual({ ok: false, reason: 'empty' })
    expect(validateRuleDomain('https://evil.com/foo')).toEqual({ ok: false, reason: 'invalid' })
  })

  it('accepts hostnames and IPs', () => {
    expect(validateRuleDomain('cdn.vendor.co.uk')).toEqual({ ok: true, value: 'cdn.vendor.co.uk' })
    expect(validateRuleDomain('10.20.0.5')).toEqual({ ok: true, value: '10.20.0.5' })
  })
})
