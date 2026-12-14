import { describe, expect, it } from 'vitest'
import {
  buildDesiredPayload,
  defaultDataForm,
  isolationError,
  isValidIpv4,
  isValidPrefix,
  mgmtFromInterface,
  trialSecondsRemaining,
} from './networkDesired.js'

describe('isValidIpv4', () => {
  it('accepts valid addresses', () => {
    expect(isValidIpv4('10.0.1.50')).toBe(true)
    expect(isValidIpv4('192.168.1.1')).toBe(true)
  })

  it('rejects invalid addresses', () => {
    expect(isValidIpv4('')).toBe(false)
    expect(isValidIpv4('999.1.1.1')).toBe(false)
    expect(isValidIpv4('not-an-ip')).toBe(false)
  })
})

describe('buildDesiredPayload', () => {
  const mgmt = {
    interface: 'enp1s0',
    dhcp4: false,
    address: '10.0.1.50',
    prefix_length: 24,
    gateway: '10.0.1.1',
    dns: '10.0.1.1',
  }

  it('builds management-only static config', () => {
    const r = buildDesiredPayload(mgmt, defaultDataForm())
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.payload.management.interface).toBe('enp1s0')
    expect(r.payload.management.ipv4.gateway).toBe('10.0.1.1')
    expect(r.payload.data).toBeUndefined()
  })

  it('includes data NIC when enabled', () => {
    const data = {
      ...defaultDataForm(),
      enabled: true,
      interface: 'enp2s0',
      address: '10.10.0.2',
      prefix_length: 24,
      route_to: '10.10.0.0/16',
      route_via: '10.0.1.1',
    }
    const r = buildDesiredPayload(mgmt, data)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.payload.data.interface).toBe('enp2s0')
    expect(r.payload.data.routes).toHaveLength(1)
  })

  it('rejects same interface for mgmt and data', () => {
    const data = { ...defaultDataForm(), enabled: true, interface: 'enp1s0' }
    const r = buildDesiredPayload(mgmt, data)
    expect(r.ok).toBe(false)
  })

  it('includes plane_isolation linked by default', () => {
    const r = buildDesiredPayload(mgmt, defaultDataForm())
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.payload.plane_isolation).toBe('linked')
    expect(r.payload.schema_version).toBe(2)
  })

  it('rejects isolated without a distinct data NIC', () => {
    const r = buildDesiredPayload(mgmt, defaultDataForm(), 'isolated')
    expect(r.ok).toBe(false)
  })

  it('accepts isolated with two NICs', () => {
    const data = { ...defaultDataForm(), enabled: true, interface: 'enp2s0', address: '10.10.0.2' }
    const r = buildDesiredPayload(mgmt, data, 'isolated')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.payload.plane_isolation).toBe('isolated')
  })
})

describe('isolationError', () => {
  it('is empty when linked', () => {
    expect(isolationError('enp1s0', defaultDataForm(), 'linked')).toBe('')
  })

  it('rejects the same interface for both roles', () => {
    const data = { ...defaultDataForm(), enabled: true, interface: 'enp1s0' }
    expect(isolationError('enp1s0', data, 'isolated')).toMatch(/distinct/)
  })
})

describe('mgmtFromInterface', () => {
  it('maps host interface snapshot', () => {
    const f = mgmtFromInterface({
      interface: 'enp1s0',
      dhcp4: false,
      ipv4: { address: '10.0.1.50', prefix_length: 24, gateway: '10.0.1.1' },
    })
    expect(f.interface).toBe('enp1s0')
    expect(f.address).toBe('10.0.1.50')
    expect(f.gateway).toBe('10.0.1.1')
  })

  it('prefers isolation management_address over first IPv4', () => {
    const f = mgmtFromInterface(
      {
        interface: 'enp1s0',
        dhcp4: false,
        ipv4: { address: '192.168.122.79', prefix_length: 24, gateway: '192.168.122.1' },
      },
      { management_address: '192.168.122.78' },
    )
    expect(f.address).toBe('192.168.122.78')
  })
})

describe('trialSecondsRemaining', () => {
  it('counts down from trial start', () => {
    const now = Date.parse('2026-01-01T12:00:30.000Z')
    const rem = trialSecondsRemaining(
      { trial_started_at: '2026-01-01T12:00:00.000Z', trial_timeout_seconds: 45 },
      now,
    )
    expect(rem).toBe(15)
  })

  it('returns null without trial metadata', () => {
    expect(trialSecondsRemaining({})).toBeNull()
  })
})

describe('isValidPrefix', () => {
  it('accepts /24', () => {
    expect(isValidPrefix(24)).toBe(true)
  })
  it('rejects out of range', () => {
    expect(isValidPrefix(0)).toBe(false)
    expect(isValidPrefix(33)).toBe(false)
  })
})
