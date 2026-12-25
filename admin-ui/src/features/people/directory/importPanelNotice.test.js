import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'
import { UNREADABLE_NOTICE_DEFAULT } from './ImportPanel.jsx'

// CTO FINAL (6c option A): ImportPanel keeps the en text of identity.import.errors.unreadableNotice as its
// defaultValue. The locale is the source; this fails as soon as the two drift apart.
describe('ImportPanel unreadable-policy notice', () => {
  it('its defaultValue is the en locale text, byte for byte', () => {
    const en = i18n.getResource('en-US', 'people', 'identity.import.errors.unreadableNotice')
    expect(typeof en).toBe('string')
    expect(UNREADABLE_NOTICE_DEFAULT).toBe(en)
  })

  it('fails on a changed copy (proof the check can fail)', () => {
    const en = i18n.getResource('en-US', 'people', 'identity.import.errors.unreadableNotice')
    expect(`${UNREADABLE_NOTICE_DEFAULT} `).not.toBe(en)
  })
})
