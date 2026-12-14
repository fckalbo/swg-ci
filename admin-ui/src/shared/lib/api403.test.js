import { describe, expect, it } from 'vitest'
import { shouldLogoutOnStatus } from './api403.js'

describe('shouldLogoutOnStatus', () => {
  it('logs out on 401 only', () => {
    expect(shouldLogoutOnStatus(401)).toBe(true)
    expect(shouldLogoutOnStatus(403)).toBe(false)
    expect(shouldLogoutOnStatus(500)).toBe(false)
  })
})
