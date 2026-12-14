import { describe, expect, it } from 'vitest'
import {
  filterByHealth,
  fleetHealthCounts,
  isControlPlaneUnreachable,
  isOffPath,
  isSilent,
  pathStatus,
  sortProblemsFirst,
} from './fleetHealth.js'

const NOW = Date.parse('2026-11-09T12:00:00Z')

/**
 * A PC stuck on :8010 because it cannot reach :8443 (old bundle with the lab CA, or :8443
 * blocked). This is the exact row /admin/endpoints returns after W1-E's bootstrap ack
 * (reports/w1-e.md "P2-1 detail"): proxy_ok=false is set by the appliance, not proven on the PC.
 */
const STUCK_ON_8010 = {
  device_id: 'stuck',
  hostname: 'PC-OLD-BUNDLE',
  status: 'active',
  protection_state: 'endpoint_only',
  bypass_alert: true,
  proxy_ok: false,
  control_plane_url_rejected: true,
  last_heartbeat: new Date(NOW - 5 * 86400000).toISOString(),
  telemetry: { proxy_ok: false, bootstrap_only: true, control_plane_url_rejected: true },
  desired_state_ack: { bootstrap_only: true, proxy_ok: false, control_plane_url_rejected: true },
}

/** A proven proxy change: a full ack on :8443 that reports the PC's proxy is not direct-to-data. */
const PROXY_CHANGED = {
  device_id: 'changed',
  hostname: 'PC-SAL-019',
  status: 'active',
  protection_state: 'endpoint_only',
  bypass_alert: true,
  proxy_ok: false,
  control_plane_url_rejected: false,
  last_heartbeat: NOW,
  telemetry: { proxy_ok: false, ca_ok: true },
  desired_state_ack: { proxy_ok: false },
}

describe('fleetHealth: a PC that cannot reach the appliance on :8443 (F-082)', () => {
  it('is its own state, not "Off the path" and not "Silent"', () => {
    expect(isControlPlaneUnreachable(STUCK_ON_8010)).toBe(true)
    expect(pathStatus(STUCK_ON_8010, NOW)).toBe('controlUnreachable')
    expect(isOffPath(STUCK_ON_8010, NOW)).toBe(false)
    expect(isSilent(STUCK_ON_8010, NOW)).toBe(false)
  })

  it('is recognised from the ack alone when telemetry was replaced', () => {
    const row = { ...STUCK_ON_8010, telemetry: null }
    expect(pathStatus(row, NOW)).toBe('controlUnreachable')
  })

  it('keeps "Off the path" for a proven proxy change', () => {
    expect(isControlPlaneUnreachable(PROXY_CHANGED)).toBe(false)
    expect(pathStatus(PROXY_CHANGED, NOW)).toBe('offPath')
    expect(isOffPath(PROXY_CHANGED, NOW)).toBe(true)
  })

  it('a rejected URL alone, while the PC still acks on :8443, is not "cannot reach"', () => {
    const row = { ...PROXY_CHANGED, proxy_ok: true, bypass_alert: false, protection_state: 'protected', control_plane_url_rejected: true }
    expect(isControlPlaneUnreachable(row)).toBe(false)
    expect(pathStatus(row, NOW)).toBe('onPath')
  })

  it('counts, filters and sorts the new state', () => {
    const onPath = { device_id: 'ok', proxy_ok: true, last_heartbeat: NOW }
    const c = fleetHealthCounts([onPath, STUCK_ON_8010, PROXY_CHANGED], NOW)
    expect(c.controlUnreachable.map((r) => r.device_id)).toEqual(['stuck'])
    expect(c.offPath.map((r) => r.device_id)).toEqual(['changed'])
    expect(c.silent).toHaveLength(0)
    expect(c.onPath).toBe(1)
    expect(filterByHealth([onPath, STUCK_ON_8010, PROXY_CHANGED], { now: NOW, healthFilter: 'controlUnreachable' }).map((r) => r.device_id)).toEqual(['stuck'])
    expect(sortProblemsFirst([onPath, STUCK_ON_8010, PROXY_CHANGED], NOW).map((r) => r.device_id)).toEqual(['changed', 'stuck', 'ok'])
  })
})

describe('fleetHealth', () => {
  it('flags off-path from bypass or proxy_ok', () => {
    expect(isOffPath({ bypass_alert: true })).toBe(true)
    expect(isOffPath({ proxy_ok: false })).toBe(true)
    expect(pathStatus({ proxy_ok: true, last_heartbeat: NOW }, NOW)).toBe('onPath')
  })

  it('counts silent after three days without heartbeat', () => {
    const silent = {
      proxy_ok: true,
      last_heartbeat: new Date(NOW - 4 * 86400000).toISOString(),
    }
    expect(isSilent(silent, NOW)).toBe(true)
    expect(pathStatus(silent, NOW)).toBe('silent')
  })

  it('sorts problems first', () => {
    const rows = [
      { device_id: 'a', proxy_ok: true, last_heartbeat: NOW },
      { device_id: 'b', bypass_alert: true, last_heartbeat: NOW },
      { device_id: 'c', proxy_ok: true, last_heartbeat: new Date(NOW - 5 * 86400000).toISOString() },
    ]
    const sorted = sortProblemsFirst(rows, NOW)
    expect(sorted.map((r) => r.device_id)).toEqual(['b', 'c', 'a'])
  })

  it('aggregates health banner counts', () => {
    const live = [
      { proxy_ok: true, last_heartbeat: NOW },
      { bypass_alert: true, last_heartbeat: NOW },
      { proxy_ok: true, last_heartbeat: new Date(NOW - 5 * 86400000).toISOString() },
    ]
    const c = fleetHealthCounts(live, NOW)
    expect(c.total).toBe(3)
    expect(c.offPath.length).toBe(1)
    expect(c.silent.length).toBe(1)
  })
})
