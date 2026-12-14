import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'
import { caseEvidenceState, caseTransferHonestyNote } from './dlpCaseDrawer.js'

const t = i18n.getFixedT('en-US', 'dataleaks')

describe('caseEvidenceState', () => {
  it('reports configured when evidence_uri is set', () => {
    const s = caseEvidenceState({ evidence_uri: 's3://bucket/key' })
    expect(s.evidenceConfigured).toBe(true)
    expect(t(s.evidenceLabelKey)).toBe(t('evidenceAvailable'))
  })

  it('reports not configured when empty', () => {
    const s = caseEvidenceState({})
    expect(s.evidenceConfigured).toBe(false)
    expect(t(s.evidenceLabelKey)).toBe(t('evidenceNotConfigured'))
  })
})

describe('caseTransferHonestyNote', () => {
  it('notes detect-and-alert for tap_stream + alert', () => {
    expect(caseTransferHonestyNote({ scan_path: 'tap_stream', risk_action: 'alert' })?.noteKey).toBe(
      'transferDetectAlert',
    )
  })
})
