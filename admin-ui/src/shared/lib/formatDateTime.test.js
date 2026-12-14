import { describe, expect, it } from 'vitest'
import { formatDateTime } from './formatDateTime.js'

describe('formatDateTime', () => {
  it('formats ISO as date then time', () => {
    const out = formatDateTime('2026-10-21T20:41:01.318000+00:00', 'en-GB')
    expect(out).toMatch(/2026/)
    expect(out).toMatch(/21/)
    expect(out.includes('T')).toBe(false)
  })

  it('returns empty for missing values', () => {
    expect(formatDateTime(null)).toBe('')
    expect(formatDateTime('')).toBe('')
  })
})
