import { describe, expect, it } from 'vitest'
import {
  AUDIT_TRAIL_STATES,
  auditTrailRaisesBanner,
  auditTrailStatusKey,
} from './auditTrailCopy.js'

describe('auditTrailCopy', () => {
  it('names exactly the eight audit-trail states from the code', () => {
    expect([...AUDIT_TRAIL_STATES].sort()).toEqual(
      [
        'empty',
        'head_lagging',
        'incomplete',
        'intact',
        'key_missing',
        'other_key',
        'tampered',
        'unsigned',
      ].sort(),
    )
  })

  it('maps each state to a system.json i18n key', () => {
    for (const status of AUDIT_TRAIL_STATES) {
      const key = auditTrailStatusKey(status)
      expect(key).toBe(`health.auditTrail.${status}`)
    }
  })

  it('raises the banner for the same states as W2-G', () => {
    expect(auditTrailRaisesBanner('empty')).toBe(false)
    expect(auditTrailRaisesBanner('intact')).toBe(false)
    expect(auditTrailRaisesBanner('unsigned')).toBe(true)
    expect(auditTrailRaisesBanner('key_missing')).toBe(true)
    expect(auditTrailRaisesBanner('head_lagging')).toBe(true)
    expect(auditTrailRaisesBanner('tampered')).toBe(true)
    expect(auditTrailRaisesBanner('other_key')).toBe(true)
    expect(auditTrailRaisesBanner('incomplete')).toBe(true)
  })
})
