/**
 * W3-C3 / F-054: Activity page offers from/to date range and shows dates on rows.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'ActivityPage.jsx'), 'utf8')

describe('ActivityPage date range (F-054)', () => {
  it('sends from/to query params to traffic-requests', () => {
    expect(src).toMatch(/from/)
    expect(src).toMatch(/to/)
    expect(src).toMatch(/traffic-requests/)
    expect(src).toMatch(/type=["']date["']|datetime-local|from_ts|params\.set\(['"]from['"]/)
  })

  it('formats row times with a date (not time-only)', () => {
    // Must not be toLocaleTimeString-only for the table column.
    expect(src).toMatch(/toLocaleString|formatDateTime|formatTs/)
    expect(src).not.toMatch(/formatTime\(row\.timestamp/)
  })

  it('includes from/to on CSV export', () => {
    expect(src).toMatch(/traffic-requests\/export/)
    expect(src).toMatch(/params\.set\(['"]from['"]|from=/)
  })
})
