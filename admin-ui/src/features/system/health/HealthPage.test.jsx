import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const here = dirname(fileURLToPath(import.meta.url))
const pageSrc = readFileSync(join(here, 'HealthPage.jsx'), 'utf8')
const localesDir = join(here, '../../../i18n/locales')

const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

describe('HealthPage honesty wiring', () => {
  it('renders unknown tile reason and settings warnings from the API', () => {
    expect(pageSrc).toMatch(/row\.detail/)
    expect(pageSrc).toMatch(/settings_warnings/)
    expect(pageSrc).toMatch(/healthPage\.settingsWarningsTitle/)
    expect(pageSrc).toMatch(/healthPage\.unknownReason/)
  })

  it('has healthPage.status.unknown in all eight locales', () => {
    for (const loc of LOCALES) {
      const raw = readFileSync(join(localesDir, loc, 'system.json'), 'utf8')
      const data = JSON.parse(raw)
      const status = data.healthPage?.status || {}
      expect(status.unknown, loc).toBeTruthy()
    }
  })
})

describe('HealthPage incomplete audit-trail acknowledgement', () => {
  it('loads verify, lists unfinished entries, and posts acknowledge for superadmins', () => {
    expect(pageSrc).toMatch(/\/admin\/audit\/verify/)
    expect(pageSrc).toMatch(/\/admin\/audit\/incomplete\/acknowledge/)
    expect(pageSrc).toMatch(/incomplete_started/)
    expect(pageSrc).toMatch(/healthPage\.auditTrail\.ackButton/)
    expect(pageSrc).toMatch(/healthPage\.auditTrail\.needSuperadmin/)
    expect(pageSrc).toMatch(/healthPage\.auditTrail\.ackConfirmBody/)
    expect(pageSrc).toMatch(/isSuperadmin/)
    expect(pageSrc).toMatch(/Dialog/)
  })

  it('has incomplete ack copy in all eight locales', () => {
    for (const loc of LOCALES) {
      const raw = readFileSync(join(localesDir, loc, 'system.json'), 'utf8')
      const data = JSON.parse(raw)
      const hp = data.healthPage?.auditTrail || {}
      expect(hp.ackButton, loc).toBeTruthy()
      expect(hp.needSuperadmin, loc).toBeTruthy()
      expect(hp.ackConfirmBody, loc).toBeTruthy()
      expect(hp.ackConfirmTitle, loc).toBeTruthy()
      const todo = data.health?.auditTrail?.incomplete?.todo || ''
      expect(todo.toLowerCase(), loc).not.toContain('acknowledge the incomplete trail on health')
      // Latin-script locales keep the product word "superadmin"; others name the role locally.
      if (['en-US', 'fr-FR', 'de-DE', 'es-ES', 'pt-BR'].includes(loc)) {
        expect(todo.toLowerCase(), loc).toMatch(/superadmin/)
      } else {
        expect(todo.length, loc).toBeGreaterThan(20)
      }
    }
  })
})

describe('HealthPage disk card (W4 exit: host volumes)', () => {
  it('renders the host report through diskUsageView, with volumes, pending walk and grow state', () => {
    expect(pageSrc).toMatch(/diskUsageView\(usageQ\.data\)/)
    expect(pageSrc).toMatch(/data-testid="disk-volumes"/)
    expect(pageSrc).toMatch(/healthPage\.diskUsageUnknown/)
    expect(pageSrc).toMatch(/healthPage\.diskCategoriesPending/)
    expect(pageSrc).toMatch(/healthPage\.diskGrowLastFailed/)
    expect(pageSrc).not.toMatch(/used_percent \?\? 0/)
  })

  it('has the disk volume copy in all eight locales', () => {
    const names = ['root', 'var', 'var_log', 'var_log_audit', 'docker', 'data', 'other']
    for (const loc of LOCALES) {
      const hp = JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8')).healthPage || {}
      for (const k of ['diskUsageUnknown', 'diskAlertVolume', 'diskCategoriesPending', 'diskGrowInProgress', 'diskGrowLastFailed']) {
        expect(hp[k], `${loc} ${k}`).toBeTruthy()
      }
      for (const n of names) expect(hp.diskVolume?.[n], `${loc} diskVolume.${n}`).toBeTruthy()
      for (const ph of ['{{name}}', '{{mount}}', '{{percent}}', '{{used}}', '{{total}}']) {
        expect(hp.diskVolumeLine, `${loc} diskVolumeLine`).toContain(ph)
      }
      expect(hp.diskGrowLastFailed, loc).toContain('{{detail}}')
    }
  })
})

// W6F-LABA-ALERTS (LABA-07): with Triton stopped the API now says models_detail
// "ai_service_unreachable". The banner must say the AI service is not answering, not "missing
// Triton weights or SWG_ML_DISABLED" (which is a different problem with a different fix).
describe('HealthPage AI service down banner', () => {
  it('shows its own banner when the AI service does not answer', () => {
    expect(pageSrc).toMatch(/models_detail === 'ai_service_unreachable'/)
    expect(pageSrc).toMatch(/health\.aiServiceDownTitle/)
    expect(pageSrc).toMatch(/health\.aiServiceDownDetail/)
  })

  it('has the banner in English, French and Arabic, in plain words', () => {
    for (const loc of ['en-US', 'fr-FR', 'ar-SA']) {
      const data = JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8'))
      const title = data.health?.aiServiceDownTitle || ''
      const detail = data.health?.aiServiceDownDetail || ''
      expect(title, loc).toBeTruthy()
      expect(detail, loc).toBeTruthy()
      for (const jargon of ['SWG_ML_DISABLED', '/ready', 'fail closed', 'weights']) {
        expect(detail, `${loc} ${jargon}`).not.toContain(jargon)
      }
    }
  })
})
