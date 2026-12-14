import { describe, expect, it } from 'vitest'
import {
  assertArchiveOnlyIds,
  canDeleteRow,
  canRevokeRow,
  duplicateHostnameKeys,
  isArchiveRow,
  isLiveRow,
  normalizeHostKey,
} from './endpointRegistry.js'

const NOW = Date.parse('2026-10-27T08:00:00Z')
const opts = { now: NOW, staleDays: 30 }

const live = {
  device_id: 'live-1',
  hostname: 'WIN11-01.corp.local',
  status: 'active',
  last_heartbeat: '2026-10-27T07:00:00Z',
}

describe('endpointRegistry', () => {
  it('normalizes host keys', () => {
    expect(normalizeHostKey('WIN11-01.corp.local')).toBe('win11-01')
    expect(normalizeHostKey('')).toBe('')
  })

  it('classifies live vs archive', () => {
    expect(isLiveRow(live, opts)).toBe(true)
    expect(isArchiveRow({ status: 'replaced' }, opts)).toBe(true)
  })

  it('sets revoke vs delete from liveness', () => {
    expect(canRevokeRow(live, opts)).toBe(true)
    expect(canDeleteRow(live, opts)).toBe(false)
  })

  it('bulk delete rejects live ids', () => {
    expect(() => assertArchiveOnlyIds(['live-1'], [live], opts)).toThrow('live')
  })

  it('finds duplicate hostname keys', () => {
    const clone = { ...live, device_id: 'live-2', hostname: 'win11-01' }
    expect(duplicateHostnameKeys([live, clone])).toEqual(new Set(['win11-01']))
  })
})
