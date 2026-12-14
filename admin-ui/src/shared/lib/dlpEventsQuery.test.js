import { describe, expect, it } from 'vitest'
import {
  DLP_EVENTS_LIMIT_DEFAULT,
  DLP_EVENTS_LIMIT_MAX,
  capDlpEventsLimit,
} from './dlpEventsQuery.js'

describe('capDlpEventsLimit', () => {
  it('keeps the API default when limit is omitted', () => {
    expect(capDlpEventsLimit(undefined)).toBe(DLP_EVENTS_LIMIT_DEFAULT)
    expect(capDlpEventsLimit(null)).toBe(DLP_EVENTS_LIMIT_DEFAULT)
    expect(capDlpEventsLimit('')).toBe(DLP_EVENTS_LIMIT_DEFAULT)
  })

  it('keeps a valid in-range limit (old 50-row page size)', () => {
    expect(capDlpEventsLimit(50)).toBe(50)
    expect(capDlpEventsLimit(1)).toBe(1)
    expect(capDlpEventsLimit(200)).toBe(DLP_EVENTS_LIMIT_MAX)
  })

  it('caps the former events-tab request of 500 to the API max', () => {
    expect(capDlpEventsLimit(500)).toBe(DLP_EVENTS_LIMIT_MAX)
    expect(capDlpEventsLimit('500')).toBe(DLP_EVENTS_LIMIT_MAX)
  })

  it('clamps non-positive and non-finite values instead of sending them', () => {
    expect(capDlpEventsLimit(0)).toBe(1)
    expect(capDlpEventsLimit(-10)).toBe(1)
    expect(capDlpEventsLimit(Number.NaN)).toBe(DLP_EVENTS_LIMIT_DEFAULT)
    expect(capDlpEventsLimit('nope')).toBe(DLP_EVENTS_LIMIT_DEFAULT)
  })

  it('truncates fractional limits the way Query(int) would', () => {
    expect(capDlpEventsLimit(199.9)).toBe(199)
    expect(capDlpEventsLimit(200.2)).toBe(DLP_EVENTS_LIMIT_MAX)
  })
})
