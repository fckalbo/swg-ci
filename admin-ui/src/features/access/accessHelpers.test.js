import { describe, expect, it } from 'vitest'
import {
  annotateDuplicateLabels,
  countCompileMap,
  isExpired,
  summarizeCompileResult,
} from './accessHelpers.js'

describe('accessHelpers', () => {
  it('treats date-only valid_until as end-of-day', () => {
    expect(isExpired('2099-01-01', Date.parse('2099-01-01T12:00:00Z'))).toBe(false)
    expect(isExpired('2020-01-01', Date.parse('2020-01-02T00:00:01Z'))).toBe(true)
  })

  it('annotates duplicate labels with id suffix', () => {
    const out = annotateDuplicateLabels([
      { id: 'abc123456', label: 'drive.google.com', half: 'outside' },
      { id: 'xyz987654', label: 'drive.google.com', half: 'outside' },
      { id: 'unique', label: 'okta.com', half: 'outside' },
    ])
    expect(out[0].dupHint).toBe('123456')
    expect(out[1].dupHint).toBe('987654')
    expect(out[2].dupHint).toBeUndefined()
  })

  it('summarizes dry-run maps without raw JSON', () => {
    expect(countCompileMap({ a: ['u1'], b: ['u2'] })).toBe(2)
    const s = summarizeCompileResult({
      would_private_apps: { app1: ['a'] },
      would_casb_apps: { host1: ['b'], host2: ['c'] },
      compiled_hash: 'sha256:abc',
    })
    expect(s).toEqual({ privateApps: 1, casbApps: 2, hash: 'sha256:abc' })
  })
})
