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
