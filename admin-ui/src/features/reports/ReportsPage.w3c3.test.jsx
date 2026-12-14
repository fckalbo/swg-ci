/**
 * W3-C3 / P-m: plain words, real format labels on past reports.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'ReportsPage.jsx'), 'utf8')

describe('ReportsPage plain words and formats (P-m)', () => {
  it('labels past jobs by catalog title, not bare report_id', () => {
    // History row must not render `{j.report_id} ·` as the only human label.
    expect(src).not.toMatch(/\{j\.report_id\} · \{periodLabel/)
    expect(src).toMatch(/title|reportTitle|plainReport/)
  })

  it('labels past jobs by their stored format, not the current selector', () => {
    expect(src).not.toMatch(/j\.format \|\| format/)
    expect(src).toMatch(/j\.format|formatLabel|format_/)
  })

  it('maps coverage / totals away from internal keys in the UI', () => {
    expect(src).toMatch(/plainCoverage|coverageLabel|t\(`reports\.coverage/)
  })
})
