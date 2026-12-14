import { describe, expect, it } from 'vitest'
import { formatCheckedAgo, gatewaySyncState } from './gatewaySync.js'

describe('gatewaySyncState', () => {
  it('says in sync only when every known gateway is healthy', () => {
    expect(gatewaySyncState([{ id: 'haproxy', status: 'healthy' }, { id: 'envoy_a', status: 'healthy' }]).state).toBe('sync')
  })

  it('single layout: sync with two of two (haproxy + envoy_a only)', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'mongodb', status: 'healthy' },
      ],
      { layout: 'lite' },
    )
    expect(state).toEqual({ state: 'sync', up: 2, total: 2 })
  })

  it('ignores a not_configured envoy_b row so Lite is not unknown', () => {
    const state = gatewaySyncState([
      { id: 'haproxy', status: 'healthy' },
      { id: 'envoy_a', status: 'healthy' },
      { id: 'envoy_b', status: 'not_configured' },
    ])
    expect(state).toEqual({ state: 'sync', up: 2, total: 2 })
  })

  it('says a gateway needs attention when one probe failed', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_b', status: 'unhealthy' },
        { id: 'mongodb', status: 'unhealthy' },
      ],
      { layout: 'ha' },
    )
    expect(state).toEqual({ state: 'attention', up: 1, total: 2 })
  })

  it('does not invent a status when the probes are missing', () => {
    expect(gatewaySyncState(undefined).state).toBe('unknown')
    expect(gatewaySyncState([{ id: 'mongodb', status: 'healthy' }]).state).toBe('unknown')
    expect(gatewaySyncState([{ id: 'haproxy', status: 'not_configured' }]).state).toBe('unknown')
  })

  it('formats the check time in the active locale', () => {
    const now = Date.parse('2026-11-07T12:00:30Z')
    const stamp = Date.parse('2026-11-07T12:00:00Z')
    expect(formatCheckedAgo(stamp, 'en-US', now)).toMatch(/30/)
    expect(formatCheckedAgo(0, 'en-US', now)).toBe('')
  })
})