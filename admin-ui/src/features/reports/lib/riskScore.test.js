import { describe, expect, it } from 'vitest'
import { riskScoreBand } from './riskScore.js'

describe('riskScoreBand', () => {
  it('uses neutral bands, not verdict names', () => {
    expect(riskScoreBand(85)).toBe('high')
    expect(riskScoreBand(70)).toBe('high')
    expect(riskScoreBand(55)).toBe('medium')
    expect(riskScoreBand(39)).toBe('low')
    expect(riskScoreBand(null)).toBe('unknown')
  })
})
