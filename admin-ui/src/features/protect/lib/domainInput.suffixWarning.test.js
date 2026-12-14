import { describe, expect, it } from 'vitest'
import { neverInspectSuffixWarning } from './domainInput.js'

describe('F-193 never-inspect suffix warning', () => {
  it('warns when the suffix has fewer than three labels (github.io)', () => {
    const w = neverInspectSuffixWarning('github.io')
    expect(w).toBeTruthy()
    expect(w.toLowerCase()).toMatch(/shared|subdomain|risk|customer|uninspected/)
  })

  it('does not warn for a three-label suffix', () => {
    expect(neverInspectSuffixWarning('docs.github.io')).toBe('')
    expect(neverInspectSuffixWarning('vendor.example.com')).toBe('')
  })
})
