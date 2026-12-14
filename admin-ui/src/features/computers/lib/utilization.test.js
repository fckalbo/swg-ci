import { describe, expect, it } from 'vitest'
import { parseUtilization } from './utilization.js'

describe('parseUtilization', () => {
  it('returns unavailable when utilization is missing', () => {
    expect(parseUtilization({})).toEqual({ available: false })
    expect(parseUtilization({ utilization: { active: 2 } })).toEqual({ available: false })
  })

  it('parses finite max/active', () => {
    expect(parseUtilization({ utilization: { active: 42, max: 50 } })).toEqual({
      available: true,
      active: 42,
      max: 50,
      left: 8,
    })
  })
})
