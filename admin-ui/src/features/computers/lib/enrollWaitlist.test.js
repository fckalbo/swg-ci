import { describe, expect, it } from 'vitest'
import { enrollWaitlistState } from './enrollWaitlist.js'

describe('enrollWaitlistState', () => {
  const fleet = Array.from({ length: 44 }, (_, i) => ({ device_id: `pc-${i}` }))

  it('stays waiting until baseline is snapshotted', () => {
    const state = enrollWaitlistState(fleet, null)
    expect(state.waiting).toBe(true)
    expect(state.newCount).toBe(0)
  })

  it('stays waiting when only pre-existing ids are present', () => {
    const baseline = new Set(fleet.map((r) => r.device_id))
    const state = enrollWaitlistState(fleet, baseline)
    expect(state.waiting).toBe(true)
    expect(state.newCount).toBe(0)
  })

  it('detects a new device_id', () => {
    const baseline = new Set(fleet.map((r) => r.device_id))
    const state = enrollWaitlistState([...fleet, { device_id: 'pc-new' }], baseline)
    expect(state.waiting).toBe(false)
    expect(state.newCount).toBe(1)
    expect(state.newIds).toEqual(['pc-new'])
  })
})
