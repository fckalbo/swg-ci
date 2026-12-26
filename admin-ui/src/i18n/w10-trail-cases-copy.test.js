/**
 * W10 A39 + E-54 and A37 copy: an accepted cloud-app risk is recorded in Admin changes and is not
 * enforced (nothing reads it at the gateway), and case Export says it downloads the evidence ZIP.
 */
import { describe, expect, it } from 'vitest'
import enReports from './locales/en-US/reports.json'
import frReports from './locales/fr-FR/reports.json'
import enInvestigate from './locales/en-US/investigate.json'
import frInvestigate from './locales/fr-FR/investigate.json'

describe('Unapproved apps: accept risk is recorded, not enforced (A39, E-54)', () => {
  it('en-US says recorded in Admin changes and not enforced, never queued or applied', () => {
    const queued = enReports.unapprovedApps.acceptQueued
    expect(queued).toContain('{{host}}')
    expect(queued).toMatch(/recorded in Admin changes/)
    expect(queued).toMatch(/not enforced/)
    expect(queued).not.toMatch(/queued|applied|\(audit only\)/i)
  })

  it('fr-FR says the same in French', () => {
    const queued = frReports.unapprovedApps.acceptQueued
    expect(queued).toContain('{{host}}')
    expect(queued).toMatch(/Changements admin/)
    expect(queued).toMatch(/n’est pas appliqué/)
    expect(queued).not.toMatch(/en file|audit seulement/i)
  })

  it('the page honesty line no longer says every action applies at the gateway', () => {
    expect(enReports.unapprovedApps.honesty).not.toMatch(/(^|\. )Actions apply per domain/)
    expect(enReports.unapprovedApps.honesty).toMatch(/Approve and Block apply per domain at the gateway/)
    expect(enReports.unapprovedApps.honesty).toMatch(/Accept risk is only recorded/)
    expect(frReports.unapprovedApps.honesty).toMatch(/Accepter le risque est seulement enregistré/)
  })
})

describe('Case export downloads the ZIP (A37)', () => {
  it('en-US and fr-FR name the ZIP, not JSON', () => {
    expect(enInvestigate.cases.exportDone).toBe('Evidence ZIP downloaded.')
    expect(frInvestigate.cases.exportDone).toMatch(/ZIP/)
    for (const v of [enInvestigate.cases.exportDone, frInvestigate.cases.exportDone]) expect(v).not.toMatch(/JSON/)
  })
})
