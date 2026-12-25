import { describe, expect, it } from 'vitest'
import { accessStatusFromZtna, internalStatusMessage, revokeBoundMessage } from './internalStatus.js'

const t = (key, opts) => {
  if (key === 'internal.revokeBound') return `bound:${opts.minutes}`
  if (key === 'internal.revokeBoundHeld') return `held:${opts.minutes}`
  if (key === 'internal.revokeBoundUnknown') return 'unknown'
  return key
}

describe('accessStatusFromZtna', () => {
  it('never treats status=ok alone as enforced', () => {
    expect(accessStatusFromZtna({ status: 'ok', configured: true })).toBe('reporting_only')
  })

  it('module off → not_available', () => {
    expect(accessStatusFromZtna({ status: 'not_configured', configured: false })).toBe('not_available')
  })

  it('enforced only when access_enforced / access_status say so', () => {
    expect(accessStatusFromZtna({ status: 'ok', access_enforced: true, access_status: 'enforced' })).toBe(
      'enforced',
    )
  })

  it('domain acl reason maps', () => {
    expect(
      accessStatusFromZtna({ status: 'ok', access_enforced: false, access_reasons: ['domain_acl'] }),
    ).toBe('domain_acl')
  })
})

describe('messages', () => {
  it('ok alone is not enforced copy', () => {
    expect(internalStatusMessage({ status: 'ok', configured: true }, t)).toBe('internal.statusNotEnforced')
  })

  it('names sync-held in revoke bound', () => {
    expect(revokeBoundMessage({ revoke_bound_seconds: { sync: 900, sync_held: true } }, t)).toBe(
      'held:15',
    )
    expect(revokeBoundMessage({ revoke_bound_seconds: { sync: 900, sync_held: false } }, t)).toBe(
      'bound:15',
    )
  })

  it('passes count equal to minutes, so the plural forms of internal.revokeBound are used', () => {
    const calls = []
    const spy = (key, opts) => { calls.push([key, opts]); return key }
    revokeBoundMessage({ revoke_bound_seconds: { sync: 180, sync_held: false } }, spy)
    expect(calls).toEqual([['internal.revokeBound', { minutes: 3, count: 3 }]])
  })

  it('unread sync_held says not known — does not claim a sync ceiling', () => {
    expect(revokeBoundMessage({ revoke_bound_seconds: { sync: 900, sync_held: null } }, t)).toBe(
      'unknown',
    )
    expect(revokeBoundMessage({ revoke_bound_seconds: { sync: 900 } }, t)).toBe('unknown')
    expect(revokeBoundMessage({}, t)).toBe('unknown')
  })
})
