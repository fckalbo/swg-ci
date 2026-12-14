import { describe, expect, it } from 'vitest'
import { endpointIdSet, findEndpointAfterCode, normalizeEndpointRows } from './firstPcTracking.js'

describe('firstPcTracking', () => {
  it('ignores PCs that were in the baseline snapshot', () => {
    const baseline = endpointIdSet([{ device_id: 'pc-old' }])
    const rows = [
      { device_id: 'pc-old' },
      { device_id: 'pc-new' },
    ]
    expect(findEndpointAfterCode(baseline, rows)?.device_id).toBe('pc-new')
    expect(findEndpointAfterCode(baseline, [{ device_id: 'pc-old' }])).toBeNull()
  })

  it('normalizes endpoint list shapes', () => {
    expect(normalizeEndpointRows({ items: [{ id: 'a' }] })).toHaveLength(1)
    expect(normalizeEndpointRows({ endpoints: [{ id: 'b' }] })[0].id).toBe('b')
  })
})
