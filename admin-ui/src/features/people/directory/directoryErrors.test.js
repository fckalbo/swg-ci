import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'
import { DIRECTORY_ERROR_KEYS, directoryErrorKey, directoryErrorText, isPolicyUnreadable } from './directoryErrors.js'

// W11 s3 round 6/6b directory error codes (FINDING W11-S3-PAGE-NAME, Arabic ruled by the CTO). The en text
// equals the sidecar's detail.message: sidecar/tests/test_w8_guidance_nav_labels.py reads these locale files.
const err = (detail, status = 503) => ({ response: { status, data: { detail } } })
const LOCALES = ['en-US', 'fr-FR', 'ar-SA']
const PAGE = { 'en-US': 'Service status', 'fr-FR': '« État des services »', 'ar-SA': 'في صفحة «صحة الخدمة»' }

describe('directory error codes → console text', () => {
  it.each([
    [{ code: 'directory_policy_unreadable', message: 'x' }, 'identity.import.errors.policyUnreadable'],
    [{ code: 'directory_policy_not_saved', message: 'x' }, 'identity.import.errors.policyNotSaved'],
    [{ code: 'directory_snapshot_not_saved', settings_saved: false, message: 'x' }, 'identity.import.errors.snapshotNotSaved'],
    [{ code: 'directory_snapshot_not_saved', settings_saved: true, message: 'x' }, 'identity.import.errors.snapshotNotSavedSettingsSaved'],
    // Without the flag the text must not claim the settings were saved.
    [{ code: 'directory_snapshot_not_saved', message: 'x' }, 'identity.import.errors.snapshotNotSaved'],
  ])('%j → %s', (detail, key) => {
    expect(directoryErrorKey(err(detail))).toBe(key)
  })

  it('leaves every other error to formatApiError', () => {
    expect(directoryErrorKey(err({ code: 'ldap_bind_failed', message: 'Bind failed' }, 502))).toBeNull()
    expect(directoryErrorKey(new Error('Network Error'))).toBeNull()
    const t = i18n.getFixedT('en-US', 'people')
    expect(directoryErrorText(t, err({ code: 'ldap_bind_failed', message: 'Bind failed' }, 502))).toBe('ldap_bind_failed: Bind failed')
  })

  it('isPolicyUnreadable is the 503 code only', () => {
    expect(isPolicyUnreadable(err({ code: 'directory_policy_unreadable' }))).toBe(true)
    expect(isPolicyUnreadable(err({ code: 'directory_policy_unreadable' }, 500))).toBe(false)
    expect(isPolicyUnreadable(err({ code: 'directory_policy_not_saved' }))).toBe(false)
    expect(isPolicyUnreadable(undefined)).toBe(false)
  })

  it.each(LOCALES.flatMap((loc) => DIRECTORY_ERROR_KEYS.map((key) => [loc, key])))(
    '%s %s is shipped and names the page by its menu label',
    (loc, key) => {
      const v = i18n.getResource(loc, 'people', key)
      expect(typeof v).toBe('string')
      expect(v).toContain(PAGE[loc])
    },
  )

  it('picks the localized text, not the English message', () => {
    const t = i18n.getFixedT('fr-FR', 'people')
    const text = directoryErrorText(t, err({ code: 'directory_policy_not_saved', message: 'English from the sidecar' }))
    expect(text).toBe(i18n.getResource('fr-FR', 'people', 'identity.import.errors.policyNotSaved'))
  })
})
