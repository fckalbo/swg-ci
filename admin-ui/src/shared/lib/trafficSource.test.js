import { describe, expect, it } from 'vitest'
import { formatTrafficSource, formatTrafficUser } from './trafficSource.js'

describe('formatTrafficSource', () => {
  it('always shows the source address', () => {
    expect(formatTrafficSource({ client_ip: '10.20.30.40' })).toContain('10.20.30.40')
  })

  it('uses (no user) instead of unattributed when only an IP is known', () => {
    expect(formatTrafficSource({ client_ip: '10.20.30.40' })).toBe('10.20.30.40 · (no user)')
  })

  it('keeps hostname and os user when known', () => {
    expect(
      formatTrafficSource({
        source_hostname: 'PC-01',
        client_ip: '10.20.30.40',
        os_user: 'samira',
      }),
    ).toBe('PC-01 · 10.20.30.40 · PC-01\\samira')
  })
})

describe('formatTrafficUser', () => {
  it('never returns unattributed for a service JWT sub', () => {
    expect(formatTrafficUser({ user_id: 'envoy-wasm', client_ip: '10.1.1.1' })).toBe('10.1.1.1 (no user)')
  })
})
