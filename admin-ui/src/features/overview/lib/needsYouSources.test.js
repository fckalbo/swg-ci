import { describe, expect, it } from 'vitest'
import { needsYouAllClear, needsYouAllSourcesReady, needsYouFailedSourceIds, querySourceStatus } from './needsYouSources.js'

describe('needsYouSources', () => {
  it('marks skipped when query disabled', () => {
    expect(querySourceStatus({ enabled: false, isPending: true })).toBe('skipped')
  })

  it('all clear only when every enabled source ok and no items', () => {
    const states = { inbox: 'ok', licence: 'ok', cert: 'skipped', appeals: 'ok' }
    expect(needsYouAllClear(states, [])).toBe(true)
    expect(needsYouAllClear(states, [{ id: 'x' }])).toBe(false)
  })

  it('detects failed sources', () => {
    const states = { inbox: 'ok', licence: 'error', cert: 'ok', appeals: 'pending' }
    expect(needsYouFailedSourceIds(states)).toEqual(['licence'])
    expect(needsYouAllSourcesReady(states)).toBe(false)
  })
})
