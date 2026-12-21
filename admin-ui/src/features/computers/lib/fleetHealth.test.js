import { describe, expect, it } from 'vitest'
import {
  filterByHealth,
  fleetHealthCounts,
  isAgentRefusing,
  isControlPlaneUnreachable,
  isNoGateway,
  isOffPath,
  isSilent,
  pathStatus,
  refusedOrders,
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

/**
 * AG-07 (broken hunt 2026-12-21): the ack writes needs_agent_update / refused on every tick, and
 * the agent reported proxy_ok=true for an empty network order, so such PCs showed "On the path".
 */
const NEEDS_UPDATE = {
  device_id: 'old-agent',
  hostname: 'PC-OLD-AGENT',
  status: 'active',
  protection_state: 'protected',
  bypass_alert: false,
  proxy_ok: true,
  last_heartbeat: NOW,
  appliance_pin: 'unknown',
  needs_agent_update: true,
  refused: [],
}

const REFUSING_NETWORK = {
  device_id: 'pin-lost',
  hostname: 'PC-PIN-LOST',
  status: 'active',
  // The fixed agent reports proxy_ok=false when it holds no proxy order: not a proven change.
  protection_state: 'endpoint_only',
  bypass_alert: true,
  proxy_ok: false,
  last_heartbeat: NOW,
  appliance_pin: 'missing',
  needs_agent_update: true,
  refused: ['network:pin_lost', 'dns:pin_lost'],
}

const REFUSING_PACKAGE = {
  device_id: 'bad-pkg',
  hostname: 'PC-BAD-PKG',
  status: 'active',
  protection_state: 'protected',
  proxy_ok: true,
  last_heartbeat: NOW,
  appliance_pin: 'pinned',
  needs_agent_update: false,
  refused: ['software:chrome:bad_signature'],
}

describe('fleetHealth: agents that need an update or refuse orders (AG-07)', () => {
  it('is never "On the path"', () => {
    expect(pathStatus(NEEDS_UPDATE, NOW)).toBe('needsAgentUpdate')
    expect(pathStatus(REFUSING_NETWORK, NOW)).toBe('needsAgentUpdate')
    expect(pathStatus(REFUSING_PACKAGE, NOW)).toBe('refusingOrders')
    expect(isAgentRefusing(REFUSING_PACKAGE)).toBe(true)
  })

  it('a refused network order is not a proven proxy change', () => {
    expect(isOffPath(REFUSING_NETWORK, NOW)).toBe(false)
  })

  it('a proven proxy change on a pinned agent stays "Off the path"', () => {
    expect(pathStatus({ ...PROXY_CHANGED, appliance_pin: 'pinned', needs_agent_update: false, refused: [] }, NOW)).toBe('offPath')
  })

  it('a silent PC stays "Silent"', () => {
    const old = { ...NEEDS_UPDATE, last_heartbeat: new Date(NOW - 5 * 86400000).toISOString() }
    expect(pathStatus(old, NOW)).toBe('silent')
  })

  it('a row from an appliance that does not send the fields stays as before', () => {
    const ok = { device_id: 'ok', status: 'active', proxy_ok: true, last_heartbeat: NOW }
    expect(isAgentRefusing(ok)).toBe(false)
    expect(pathStatus(ok, NOW)).toBe('onPath')
  })

  it('counts and filters them, and they rise above "On the path"', () => {
    const ok = { device_id: 'ok', status: 'active', proxy_ok: true, last_heartbeat: NOW }
    const rows = [ok, NEEDS_UPDATE, REFUSING_PACKAGE, REFUSING_NETWORK]
    const counts = fleetHealthCounts(rows, NOW)
    expect(counts.onPath).toBe(1)
    expect(counts.agentRefusing.map((r) => r.device_id)).toEqual(['old-agent', 'bad-pkg', 'pin-lost'])
    expect(counts.offPath).toHaveLength(0)
    expect(filterByHealth(rows, { now: NOW, healthFilter: 'agentRefusing' })).toHaveLength(3)
    expect(filterByHealth(rows, { now: NOW, healthFilter: 'onPath' }).map((r) => r.device_id)).toEqual(['ok'])
    expect(sortProblemsFirst(rows, NOW).at(-1).device_id).toBe('ok')
  })
})

describe('fleetHealth: no client gateway on the appliance (round 2)', () => {
  const NO_GATEWAY = {
    device_id: 'nogw',
    status: 'active',
    // An old agent says proxy_ok=true for proxy_mode "none"; the appliance knows what it sent.
    proxy_ok: true,
    protection_state: 'endpoint_only',
    bypass_alert: true,
    no_gateway: true,
    desired_proxy_mode: 'none',
    last_heartbeat: NOW,
  }

  it('is off the path, for its own stated reason', () => {
    expect(isNoGateway(NO_GATEWAY)).toBe(true)
    expect(isOffPath(NO_GATEWAY, NOW)).toBe(true)
    expect(pathStatus(NO_GATEWAY, NOW)).toBe('offPath')
    expect(isNoGateway(PROXY_CHANGED)).toBe(false)
  })

  it('is off the path even when the appliance has not yet flagged the row', () => {
    expect(isOffPath({ ...NO_GATEWAY, protection_state: 'protected', bypass_alert: false, no_gateway: undefined }, NOW)).toBe(true)
  })
})

/**
 * Merge with the Linux agent pack: the ack's refused list (row.refused and telemetry.refused are the
 * same list, sidecar/app/pilot/admin_routes.py) also carries "<area>:unsupported_*" / "<area>:error_*"
 * system codes. Those are not refused orders; every other code, known or not, still is.
 */
function pinnedRow(id, refused) {
  return {
    device_id: id,
    hostname: id.toUpperCase(),
    os: 'linux',
    status: 'active',
    protection_state: 'protected',
    bypass_alert: false,
    proxy_ok: true,
    last_heartbeat: NOW,
    appliance_pin: 'pinned',
    needs_agent_update: false,
    refused,
    telemetry: { os: 'linux', proxy_ok: true, refused },
  }
}

describe('fleetHealth: unsupported and error codes are not refused orders (Linux pack merge)', () => {
  it('a PC that reports only unsupported and error codes is not "Refusing orders"', () => {
    const r = pinnedRow('lnx-wayland', ['dlp_clipboard:unsupported_wayland', 'dlp_print:error_cups_unreachable'])
    expect(refusedOrders(r)).toEqual([])
    expect(isAgentRefusing(r)).toBe(false)
    expect(pathStatus(r, NOW)).toBe('onPath')
    expect(fleetHealthCounts([r], NOW).agentRefusing).toHaveLength(0)
  })

  it('a genuine refusal next to an unsupported code is still refusing, and only it is listed', () => {
    const r = pinnedRow('lnx-mixed', ['ca:bad_signature', 'dlp_clipboard:unsupported_wayland'])
    expect(refusedOrders(r)).toEqual(['ca:bad_signature'])
    expect(isAgentRefusing(r)).toBe(true)
    expect(pathStatus(r, NOW)).toBe('refusingOrders')
  })

  it('a code the console does not know is still refusing', () => {
    for (const code of ['dlp_print:quarantine_full', 'software:unsupported_x:unsigned']) {
      const r = pinnedRow('lnx-unknown', [code])
      expect(refusedOrders(r)).toEqual([code])
      expect(isAgentRefusing(r)).toBe(true)
      expect(pathStatus(r, NOW)).toBe('refusingOrders')
    }
  })
})
