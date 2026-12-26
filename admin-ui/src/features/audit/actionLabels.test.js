/**
 * W6-R round 2: the refused-enrolment trail rows have plain labels in Admin Changes, in all eight
 * locales, instead of the raw-code fallback ("endpoint enroll refused").
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { plainActionLabel } from './actionLabels.js'

const localesDir = join(dirname(fileURLToPath(import.meta.url)), '../../i18n/locales')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']
const CODES = ['endpoint_enroll_refused', 'endpoint_enroll_refused_suppressed']

function actions(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'investigate.json'), 'utf8')).adminChanges?.action || {}
}

/** i18next-like t over one locale's adminChanges.action (codes have no dots here). */
function tFor(loc) {
  const a = actions(loc)
  return (key, opts) => {
    const m = /^adminChanges\.action\.(.+)$/.exec(key)
    const hit = m ? a[m[1]] : undefined
    return typeof hit === 'string' ? hit : (opts?.defaultValue ?? key)
  }
}

describe('Admin Changes labels for refused enrolments (W6-R)', () => {
  it.each(LOCALES)('%s has a label for each refused-enrolment action', (loc) => {
    for (const code of CODES) {
      const label = actions(loc)[code]
      expect(label, `${loc} ${code}`).toBeTruthy()
      expect(plainActionLabel(code, tFor(loc)), `${loc} ${code}`).toBe(label)
      expect(label, `${loc} ${code}`).not.toBe(code.replace(/[._]/g, ' '))
    }
    expect(actions(loc).endpoint_enroll_refused).not.toBe(actions(loc).endpoint_enroll_refused_suppressed)
  })

  it('en-US says what happened in plain words; fr-FR and ar-SA are written, not copied', () => {
    expect(actions('en-US').endpoint_enroll_refused).toBe('Refused a computer enrolment')
    expect(actions('en-US').endpoint_enroll_refused_suppressed).toBe('Refused more enrolments this hour (not listed one by one)')
    for (const loc of ['fr-FR', 'ar-SA']) {
      for (const code of CODES) expect(actions(loc)[code], `${loc} ${code}`).not.toBe(actions('en-US')[code])
    }
  })

  it('falls back to the English label, not the raw code, when a locale has none', () => {
    const none = (key, opts) => opts?.defaultValue ?? key
    expect(plainActionLabel('endpoint_enroll_refused', none)).toBe('Refused a computer enrolment')
    expect(plainActionLabel('endpoint_enroll_refused_suppressed', none)).toBe(
      'Refused more enrolments this hour (not listed one by one)',
    )
  })
})

/** W10 A18, A39, A37: the new trail actions have plain labels in en, fr and ar; others fall back to English. */
const W10_CODES = {
  category_domains_add: 'Added sites to a category',
  category_clear: 'Cleared a category',
  shadow_it_accept_risk: 'Accepted the risk of a cloud app',
  shadow_it_action: 'Recorded a choice for a cloud app',
  case_status_change: 'Changed the status of a case',
}

describe('Admin Changes labels for the W10 trail actions', () => {
  it.each(['en-US', 'fr-FR', 'ar-SA'])('%s has a written label for each new action', (loc) => {
    for (const code of Object.keys(W10_CODES)) {
      const label = actions(loc)[code]
      expect(label, `${loc} ${code}`).toBeTruthy()
      expect(plainActionLabel(code, tFor(loc)), `${loc} ${code}`).toBe(label)
      expect(label, `${loc} ${code}`).not.toBe(code.replace(/[._]/g, ' '))
    }
  })

  it('en-US says what happened in plain words; fr-FR and ar-SA are written, not copied', () => {
    for (const [code, en] of Object.entries(W10_CODES)) {
      expect(actions('en-US')[code], code).toBe(en)
      for (const loc of ['fr-FR', 'ar-SA']) expect(actions(loc)[code], `${loc} ${code}`).not.toBe(en)
    }
  })

  it('falls back to the English label, not the raw code, when a locale has none', () => {
    const none = (key, opts) => opts?.defaultValue ?? key
    for (const [code, en] of Object.entries(W10_CODES)) expect(plainActionLabel(code, none), code).toBe(en)
  })
})
