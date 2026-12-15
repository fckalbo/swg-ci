import { describe, expect, it } from 'vitest'
import { formatCheckedAgo, gatewaySyncState, gatewayIdsForLayout } from './gatewaySync.js'

describe('gatewaySyncState (W4-HONEST-UI A02 / D-1)', () => {
  it('counts gateway copies only (envoy_*), not the entry point', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'mongodb', status: 'healthy' },
      ],
      { layout: 'lite' },
    )
    // D-1 option 1: Lite is 1 of 1 (envoy_a only).
    expect(state.up).toBe(1)
    expect(state.total).toBe(1)
    expect(['sync', 'healthy']).toContain(state.state)
  })

  it('HA layout counts two gateway copies (not 3 with HAProxy)', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      { layout: 'ha' },
    )
    expect(state.up).toBe(2)
    expect(state.total).toBe(2)
  })

  it('marks attention when one gateway copy is unhealthy', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'unhealthy' },
      ],
      { layout: 'ha' },
    )
    expect(state).toMatchObject({ state: 'attention', up: 1, total: 2 })
  })

  it('flags entry point down while still counting copies', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'unhealthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      { layout: 'ha' },
    )
    expect(state.state).toBe('attention')
    expect(state.entryPointDown).toBe(true)
    expect(state.up).toBe(2)
    expect(state.total).toBe(2)
  })

  it('ignores a not_configured envoy_b row so Lite is not unknown', () => {
    const state = gatewaySyncState(
      [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'not_configured' },
      ],
      { layout: 'lite' },
    )
    expect(state.up).toBe(1)
    expect(state.total).toBe(1)
  })

  it('does not invent a status when the probes are missing', () => {
    expect(gatewaySyncState(undefined).state).toBe('unknown')
    expect(gatewaySyncState([{ id: 'mongodb', status: 'healthy' }]).state).toBe('unknown')
  })

  it('layout helper lists envoy copies only for the count', () => {
    expect(gatewayIdsForLayout('lite')).toEqual(['envoy_a'])
    expect(gatewayIdsForLayout('standard')).toEqual(['envoy_a'])
    expect(gatewayIdsForLayout('ha')).toEqual(['envoy_a', 'envoy_b'])
  })

  it('formats the check time in the active locale', () => {
    const now = Date.parse('2026-11-07T12:00:30Z')
    const stamp = Date.parse('2026-11-07T12:00:00Z')
    expect(formatCheckedAgo(stamp, 'en-US', now)).toMatch(/30/)
    expect(formatCheckedAgo(0, 'en-US', now)).toBe('')
  })
})
