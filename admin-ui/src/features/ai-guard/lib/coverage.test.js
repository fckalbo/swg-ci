import { describe, expect, it } from 'vitest'
import { COVERAGE_VALUES, coverageKey, coverageTone, formatToday, guardDownFrom } from './coverage.js'

describe('coverage', () => {
  it('passes the four server values through', () => {
    for (const v of COVERAGE_VALUES) expect(coverageKey({ coverage: v })).toBe(v)
  })

  it('never claims a check it was not told about', () => {
    expect(coverageKey({})).toBe('unknown')
    expect(coverageKey({ coverage: 'everything' })).toBe('unknown')
    expect(coverageKey(null)).toBe('unknown')
  })

  it('only the general reader looks like a check', () => {
    expect(coverageTone('universal')).toBe('allow')
    expect(coverageTone('blocked')).toBe('block')
    expect(coverageTone('not_inspected')).toBe('neutral')
    expect(coverageTone('not_checked')).toBe('neutral')
  })

  it('shows a capped count as 10,000+', () => {
    expect(formatToday(12)).toBe('12')
    expect(formatToday(10000, true)).toBe('10,000+')
    expect(formatToday(undefined)).toBe('0')
  })
})

describe('guard down (m13)', () => {
  it('only a down health or cluster row is down', () => {
    expect(guardDownFrom({ sensors: [{ id: 'ai_guard_health', status: 'down' }] })).toBe(true)
    expect(guardDownFrom({ sensors: [{ id: 'ai_guard_cluster', status: 'down' }] })).toBe(true)
    expect(guardDownFrom({ sensors: [{ id: 'ai_guard_health', status: 'degraded' }, { id: 'ai_guard_drill', status: 'down' }] }))
      .toBe(false)
    expect(guardDownFrom({ sensors: [{ id: 'ai_guard_health', status: 'unknown' }] })).toBe(false)
    expect(guardDownFrom(undefined)).toBe(false)
  })
  it('while down, a checked or blocked chip reads not checked right now; the others keep their words', () => {
    expect(coverageKey({ coverage: 'universal' }, true)).toBe('guard_down')
    expect(coverageKey({ coverage: 'blocked' }, true)).toBe('guard_down')
    for (const v of ['not_inspected', 'block_not_enforced', 'not_checked']) expect(coverageKey({ coverage: v }, true)).toBe(v)
    expect(coverageTone('guard_down')).toBe('neutral')
  })
})
