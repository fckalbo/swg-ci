/**
 * W4-H: partial locale badges must come from key coverage, not a hard-coded list.
 */
import { describe, expect, it } from 'vitest'
import { SUPPORTED_LOCALES } from './locales.js'
import { isLocalePartial, localeCoverage } from './localeCoverage.js'

describe('localeCoverage (W4-H)', () => {
  it('exposes isLocalePartial derived from key coverage', () => {
    expect(typeof isLocalePartial).toBe('function')
    expect(isLocalePartial('en-US')).toBe(false)
    const de = localeCoverage('de-DE')
    expect(de.total).toBeGreaterThan(0)
    expect(de.ratio).toBeGreaterThan(0)
    expect(typeof de.partial).toBe('boolean')
  })

  it('SUPPORTED_LOCALES.partial matches coverage computation', () => {
    for (const loc of SUPPORTED_LOCALES) {
      expect(Boolean(loc.partial), loc.code).toBe(isLocalePartial(loc.code))
    }
  })
})
