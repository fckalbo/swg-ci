// W9-1e R3 item 11 (design: docs/design/w9-1-siem-tls.md §13.11): the SIEM export path row is a
// console & history row on Health, shown with its own status (never dropped, never recoloured).
import { describe, expect, it } from 'vitest'
import en from '@/i18n/locales/en-US/system.json'
import fr from '@/i18n/locales/fr-FR/system.json'
import ar from '@/i18n/locales/ar-SA/system.json'
import { groupHealthComponents } from './healthPlainGroups.js'

describe('SIEM export path on Health (W9-1e)', () => {
  it.each(['unhealthy', 'not_configured', 'healthy'])('places siem_export_path (%s) in the console group', (status) => {
    const groups = groupHealthComponents({
      components: [
        { id: 'siem_export_path', status, name: 'SIEM export path', reason: 'exporter_down' },
        { id: 'redis', status: 'healthy', name: 'Redis' },
      ],
    })
    const consoleRows = groups.find((g) => g.id === 'console')?.rows ?? []
    const row = consoleRows.find((r) => r.id === 'siem_export_path')
    expect(row, 'the row is shown in console & history').toBeTruthy()
    expect(row.status).toBe(status)
    for (const g of groups.filter((x) => x.id !== 'console')) {
      expect(g.rows.map((r) => r.id)).not.toContain('siem_export_path')
    }
  })
})

describe('SIEM export path label (W9-1e)', () => {
  it('has a plain label in en-US, fr-FR and ar-SA, and the Arabic is Arabic', () => {
    for (const [lng, bundle] of [
      ['en-US', en],
      ['fr-FR', fr],
      ['ar-SA', ar],
    ]) {
      const label = bundle?.healthPage?.components?.siem_export_path
      expect(typeof label === 'string' && label.trim().length > 0, `${lng} label`).toBe(true)
    }
    expect(ar.healthPage.components.siem_export_path).toMatch(/[\u0600-\u06FF]/)
    expect(ar.healthPage.components.siem_export_path).not.toBe(fr.healthPage.components.siem_export_path)
  })
})
