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
