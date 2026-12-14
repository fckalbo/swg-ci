import { describe, expect, it } from 'vitest'
import { normalizeRbiOverview, rbiApiErrorKind, rbiCapacityReason, rbiSessionId } from './rbiCapacity.js'

describe('normalizeRbiOverview', () => {
  it('reads Goblin contract fields', () => {
    const o = normalizeRbiOverview({
      engine: 'goblin',
      filtered: false,
      max_sessions: 10,
      active: 3,
      remaining: 7,
      available: true,
      default_duration_minutes: 30,
    })
    expect(o.engine).toBe('goblin')
    expect(o.filtered).toBe(false)
    expect(o.maxSessions).toBe(10)
    expect(o.active).toBe(3)
    expect(o.remaining).toBe(7)
    expect(o.available).toBe(true)
  })

  it('falls back to legacy capacity fields', () => {
    const o = normalizeRbiOverview({ active_sessions: 2, remaining_capacity: 0, max_sessions: 2 })
    expect(o.active).toBe(2)
    expect(o.remaining).toBe(0)
  })

  it('marks unavailable on rbi_unavailable', () => {
    expect(normalizeRbiOverview({ available: false }).available).toBe(false)
    expect(normalizeRbiOverview({ error: 'rbi_unavailable' }).available).toBe(false)
  })
})

describe('rbiSessionId', () => {
  it('uses rbi_session_id only', () => {
    expect(rbiSessionId({ rbi_session_id: 'g-1' })).toBe('g-1')
    expect(rbiSessionId({ engine: 'goblin' })).toBe('')
  })
})

describe('rbiApiErrorKind', () => {
  it('maps HTTP codes and error codes', () => {
    expect(rbiApiErrorKind({ response: { status: 503, data: { detail: { error: 'rbi_unavailable' } } } })).toBe(
      'unavailable',
    )
    expect(rbiApiErrorKind({ response: { status: 429, data: { detail: { error: 'rbi_capacity', reason: 'pool full' } } } })).toBe(
      'capacity',
    )
    expect(rbiApiErrorKind({ response: { status: 403, data: { detail: { error: 'rbi_forbidden' } } } })).toBe('forbidden')
  })

  it('extracts capacity reason', () => {
    expect(
      rbiCapacityReason({
        response: { data: { detail: { error: 'rbi_capacity', reason: 'All 10 sessions in use' } } },
      }),
    ).toBe('All 10 sessions in use')
  })
})