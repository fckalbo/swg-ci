import { describe, expect, it } from 'vitest'
import {
  trafficRowHasIdentifyingFields,
  trafficRowsForEndpoint,
  trafficRowsLackIdentifyingFields,
} from './trafficMatch.js'

describe('trafficMatch', () => {
  const rows = [
    { device_id: 'dev-a', client_ip: '10.0.0.2', source_hostname: 'other-pc.corp' },
    { device_id: 'dev-b', client_ip: '10.0.0.5', source_hostname: 'new-pc.corp' },
  ]

  it('matches by device_id', () => {
    expect(trafficRowsForEndpoint(rows, { device_id: 'dev-b' })).toHaveLength(1)
    expect(trafficRowsForEndpoint(rows, { device_id: 'dev-z' })).toHaveLength(0)
  })

  it('matches by hostname and ip', () => {
    expect(trafficRowsForEndpoint(rows, { hostname: 'new-pc' })).toHaveLength(1)
    expect(trafficRowsForEndpoint(rows, { last_ip: '10.0.0.5' })).toHaveLength(1)
  })

  it('detects rows without identifying fields', () => {
    expect(trafficRowHasIdentifyingFields({ url: 'http://example' })).toBe(false)
    expect(trafficRowsLackIdentifyingFields([{ url: 'x' }, { path: '/' }])).toBe(true)
    expect(trafficRowsLackIdentifyingFields([])).toBe(false)
    expect(trafficRowsLackIdentifyingFields(rows)).toBe(false)
  })
})
