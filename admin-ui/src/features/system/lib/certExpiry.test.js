import { describe, expect, it } from 'vitest'
import {
  autoRenewWarnBelowDays,
  certBandThresholds,
  certExpiryChipTone,
  certExpiryTone,
} from './certExpiry.js'

const AUTO_CASES = [
  [300, 'ok'],
  [119, 'ok'],
  [39, 'ok'],
  [9, 'ok'],
  [7, 'ok'],
  [6, 'warn'],
  [3, 'critical'],
  [1, 'critical'],
]

describe('certExpiryTone auto-renewed (inspection leaf + Admin UI)', () => {
  it.each(AUTO_CASES)('30-day leaf: %s days → %s', (days, band) => {
    expect(certExpiryTone(days, { lifetimeDays: 30, autoRenewed: true })).toBe(band)
  })

  it.each(AUTO_CASES)('397-day Admin UI: %s days → %s', (days, band) => {
    expect(certExpiryTone(days, { lifetimeDays: 397, autoRenewed: true })).toBe(band)
  })

  it('fresh install is ok, not critical', () => {
    expect(certExpiryTone(29.9, { lifetimeDays: 30, autoRenewed: true })).toBe('ok')
    expect(certExpiryTone(397, { lifetimeDays: 397, autoRenewed: true })).toBe('ok')
  })
})

describe('certExpiryTone non-auto (CA / operator-supplied)', () => {
  it('uses 30% / 10% of lifetime', () => {
    expect(certExpiryTone(119, { lifetimeDays: 397, autoRenewed: false })).toBe('warn')
    expect(certExpiryTone(39.7, { lifetimeDays: 397, autoRenewed: false })).toBe('critical')
    expect(certExpiryTone(9, { lifetimeDays: 30, autoRenewed: false })).toBe('warn')
    expect(certBandThresholds(30)).toEqual({ warn: 9, critical: 3 })
  })
})

describe('autoRenewWarnBelowDays', () => {
  it('is ROTATE_BEFORE_DAYS minus check interval in days (defaults 7, 1800s)', () => {
    expect(autoRenewWarnBelowDays()).toBeCloseTo(7 - 1800 / 86400, 8)
  })
})

describe('certExpiryTone legacy (no auto_renewed hint) — F-148', () => {
  it('does not warn at 9 or 21 days; warn only once renewal is overdue', () => {
    expect(certExpiryTone(21)).toBe('ok')
    expect(certExpiryTone(9)).toBe('ok')
    expect(certExpiryTone(7)).toBe('ok')
    expect(certExpiryTone(6)).toBe('warn')
    expect(certExpiryTone(3)).toBe('critical')
    expect(certExpiryTone(2)).toBe('critical')
  })
})

describe('certExpiryChipTone', () => {
  it('maps warn to accent chip tone', () => {
    expect(certExpiryChipTone('warn')).toBe('accent')
  })
})
