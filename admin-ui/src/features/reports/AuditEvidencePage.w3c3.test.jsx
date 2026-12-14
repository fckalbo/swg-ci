/**
 * W3-C3 / P-n: when evidence is off, plain message — no flag name.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'AuditEvidencePage.jsx'), 'utf8')
const locale = JSON.parse(
  readFileSync(join(here, '../../i18n/locales/en-US/reports.json'), 'utf8'),
)

describe('AuditEvidencePage off copy (P-n)', () => {
  it('does not surface FF_AUDIT_BUNDLE_ENABLED in the off state', () => {
    expect(locale.auditEvidence.offBody).not.toMatch(/FF_AUDIT_BUNDLE/)
    expect(locale.auditEvidence.offBody).toMatch(/Evidence files are not enabled on this appliance/i)
    // When disabled, do not paint API honesty that embeds the flag name.
    expect(src).toMatch(/offBody|Evidence files are not enabled/)
    expect(src).not.toMatch(/honesty=\{statusQ\.data\?\.honesty \|\|/)
  })
})
