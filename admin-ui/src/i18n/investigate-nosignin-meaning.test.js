import { describe, expect, it } from 'vitest'
import en from './locales/en-US/investigate.json'
import fr from './locales/fr-FR/investigate.json'
import ar from './locales/ar-SA/investigate.json'

/**
 * W9 follow-up (item 8): the Activity banner for a PC with no one signed in. The French once read
 * "Personne connectée" ("person signed in"), the opposite of en-US "No one signed in". The ar-SA
 * "لا أحد مسجّل" ("no one registered") becomes "signed in" (RULING W9 ITEM 8 ARABIC).
 */
describe('activity.noSignIn keeps its meaning', () => {
  it('en-US says no one is signed in', () => {
    expect(en.activity.noSignIn).toBe('{{pc}} · No one signed in')
  })

  it('fr-FR says no one is signed in and keeps {{pc}}', () => {
    const value = fr.activity.noSignIn
    expect(value).toContain('{{pc}}')
    expect(value).not.toMatch(/Personne connectée/)
    expect(value).toMatch(/Personne n['’]est connecté/)
  })

  it('ar-SA says no one is signed in and keeps {{pc}}', () => {
    const value = ar.activity.noSignIn
    expect(value).toBe('{{pc}} · لا أحد مسجّل الدخول')
    expect(value).toContain('{{pc}}')
    expect(value).toContain('مسجّل الدخول')
    expect(value).not.toBe('{{pc}} · لا أحد مسجّل')
  })
})
