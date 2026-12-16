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
    expect(state).toEqual({ state: 'sync', up: 1, total: 1, entryPointDown: false })
  })

  it('says in sync only when every known gateway is healthy', () => {
    expect(gatewaySyncState([{ id: 'haproxy', status: 'healthy' }, { id: 'envoy_a', status: 'healthy' }])).toEqual({
      state: 'sync',
      up: 1,
      total: 1,
      entryPointDown: false,
    })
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
    expect(state).toEqual({ state: 'sync', up: 2, total: 2, entryPointDown: false })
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
    expect(state).toEqual({ state: 'attention', up: 1, total: 2, entryPointDown: false })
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
    expect(state).toEqual({ state: 'attention', up: 2, total: 2, entryPointDown: true })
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
    expect(state).toEqual({ state: 'sync', up: 1, total: 1, entryPointDown: false })
    // Same rows with no layout from the health API: still not unknown.
    expect(
      gatewaySyncState([
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'not_configured' },
      ]),
    ).toEqual({ state: 'sync', up: 1, total: 1, entryPointDown: false })
  })

  it('does not invent a status when the probes are missing', () => {
    expect(gatewaySyncState(undefined).state).toBe('unknown')
    expect(gatewaySyncState([{ id: 'mongodb', status: 'healthy' }]).state).toBe('unknown')
    expect(gatewaySyncState([{ id: 'haproxy', status: 'not_configured' }])).toEqual({
      state: 'unknown',
      up: 0,
      total: 0,
      entryPointDown: false,
    })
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
