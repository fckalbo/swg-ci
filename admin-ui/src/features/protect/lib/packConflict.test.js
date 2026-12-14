import { describe, expect, it } from 'vitest'
import { packConflictHost, packConflictLabel } from './packConflict.js'

describe('packConflictHost', () => {
  it('prefers host over domain', () => {
    expect(packConflictHost({ host: 'vendor.co', domain: 'ignored.example' })).toBe('vendor.co')
  })

  it('falls back to domain', () => {
    expect(packConflictHost({ domain: 'legacy.example' })).toBe('legacy.example')
  })
})

describe('packConflictLabel', () => {
  it('formats host with rule_id', () => {
    expect(packConflictLabel({ host: 'vendor.co', rule_id: 'r1' })).toBe('vendor.co (r1)')
  })
})
