import { describe, expect, it } from 'vitest'
import { PASSWORD_MIN_LENGTH, passwordPolicyClientHint } from './passwordPolicy.js'

describe('password policy client hints (F-016)', () => {
  it('requires at least 12 characters and refuses username substring', () => {
    expect(PASSWORD_MIN_LENGTH).toBe(12)
    expect(passwordPolicyClientHint('short', 'admin')).toBe('tooShort')
    expect(passwordPolicyClientHint('twelve-char1', 'admin')).toBe(null)
    expect(passwordPolicyClientHint('xxadminxx!!!!', 'admin')).toBe('containsUsername')
  })
})
