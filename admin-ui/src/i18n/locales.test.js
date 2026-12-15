import { describe, expect, it } from 'vitest'
import i18n, { I18N_NAMESPACES, applyDocumentLocale, deepMergeLocales } from './index.js'

describe('locale namespaces', () => {
  it('keeps existing keys reachable without a namespace prefix', () => {
    expect(I18N_NAMESPACES).toEqual([
      'common',
      'overview',
      'views',
      'protect',
      'people',
      'apps',
      'investigate',
      'dataleaks',
      'reports',
      'system',
      'setup',
      'computers',
      'advanced',
      'ai',
    ])
    expect(i18n.t('nav2.protect')).toBe('Protect web')
    expect(i18n.t('dashboard.title')).toBe('Overview')
    expect(i18n.t('fileScan.title')).toContain('File scanning')
    expect(i18n.t('security.casb.modeTitle')).toBe('Cloud-app access by group')
    expect(i18n.t('onboarding.title')).toBeTruthy()
    expect(i18n.t('identity.title')).toBeTruthy()
    expect(i18n.t('reports.title')).toBeTruthy()
    expect(i18n.t('health.title')).toBeTruthy()
    expect(i18n.t('ksar.addRule')).toBe('Add a rule')
  })

  it('falls back to English and translates French and Arabic', async () => {
    expect(i18n.t('ksar.addRule', { lng: 'de-DE' })).toBe('Add a rule')
    expect(i18n.t('ksar.addRule', { lng: 'fr-FR' })).toBe('Ajouter une règle')
    expect(i18n.t('ksar.addRule', { lng: 'ar-SA' })).toBe('إضافة قاعدة')
    expect(i18n.t('nav2.protect', { lng: 'fr-FR' })).not.toBe('Protect web')
  })

  it('deep-merges split objects such as security', () => {
    const merged = deepMergeLocales(
      { security: { av: { title: 'Scan' } } },
      { security: { casb: { modeTitle: 'Cloud' } } },
    )
    expect(merged.security.av.title).toBe('Scan')
    expect(merged.security.casb.modeTitle).toBe('Cloud')
  })

  it('does not touch the document when there is no DOM', () => {
    expect(() => applyDocumentLocale('ar-SA')).not.toThrow()
  })
})
