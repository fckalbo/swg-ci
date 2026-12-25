import i18next from 'i18next'
import { describe, expect, it } from 'vitest'
import { AR_PLURAL_FORMS } from './arPluralParity.js'
import { I18N_NAMESPACES, deepMergeLocales } from './index.js'
import manifest from './w8-s13-keys.json'

// W8 slice 13 (CTO rulings W8 SLICE 13 ARABIC and W8 SLICE 13 COMMIT): the rev 4e copy in ar-SA.
// Checks every slice-13 key: it exists in en, fr and ar; ar is Arabic wherever en has words;
// placeholders equal en; i18next 26 picks the right Arabic plural form at 0/1/2/3/11/100; and the
// D4/D5 count rules: _few/_many/_other always show {{count}}, _one/_two may drop it, _zero shows it
// unless it is a natural negative sentence, and label chips show it in all six forms.
const modules = import.meta.glob('./locales/{en-US,fr-FR,ar-SA}/*.json', { eager: true })
const file = (lang, ns) => modules[`./locales/${lang}/${ns}.json`]?.default
const at = (obj, path) => path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj)
const PH = /\{\{\s*([\w.]+)\s*\}\}/g
const placeholders = (s) => [...new Set([...String(s).matchAll(PH)].map((m) => m[1]))].sort()
// The placeholder that carries the number: {{count}}, unless the manifest names another for a key
// (CTO ruling W8 SLICE 13 TEST CHANGES, P4: apps internal.revokeBound uses {{minutes}}).
const CARRIERS = manifest.countCarriers ?? {}
const negative = (s) => /(^|[\s«(])(لا|لن|لم|ليس|ليست)(?=[\s»)،.]|$)/.test(s)
const LABELS = new Set(manifest.labels.map(([ns, path]) => `${ns}:${path}`))
const EXPECT = { 0: 'zero', 1: 'one', 2: 'two', 3: 'few', 11: 'many', 100: 'other' }

function entries(lang, ns, path) {
  const obj = file(lang, ns)
  const plain = at(obj, path)
  const forms = Object.fromEntries(
    (lang === 'ar-SA' ? AR_PLURAL_FORMS : ['one', 'other'])
      .map((f) => [f, at(obj, `${path}_${f}`)])
      .filter(([, v]) => v !== undefined),
  )
  return { plain, forms }
}

const ar = i18next.createInstance()
const merged = {}
for (const ns of I18N_NAMESPACES) if (file('ar-SA', ns)) deepMergeLocales(merged, file('ar-SA', ns))
await ar.init({ lng: 'ar-SA', resources: { 'ar-SA': { translation: merged } }, interpolation: { escapeValue: false } })

describe('W8 slice 13: ar-SA copy', () => {
  it('the manifest is not empty and i18next resolves Arabic plurals with six forms', () => {
    expect(manifest.keys.length).toBeGreaterThan(400)
    expect(ar.services.pluralResolver.getSuffix('ar-SA', 3)).toBe('_few')
    expect(ar.services.pluralResolver.getSuffix('ar-SA', 11)).toBe('_many')
  })

  it.each(manifest.keys)('%s %s: en, fr and ar agree', (ns, path) => {
    const carrier = CARRIERS[`${ns}:${path}`] ?? 'count'
    const withoutCount = (list) => list.filter((p) => p !== carrier)
    const hasCount = (s) => placeholders(s).includes(carrier)
    const en = entries('en-US', ns, path)
    const fr = entries('fr-FR', ns, path)
    const a = entries('ar-SA', ns, path)
    const enPlural = Object.keys(en.forms).length > 0
    const countBase = typeof en.plain === 'string' && hasCount(en.plain)
    expect(enPlural || typeof en.plain === 'string', `${ns}:${path} missing in en`).toBe(true)
    expect(Object.keys(fr.forms).sort(), `${ns}:${path} fr forms`).toEqual(Object.keys(en.forms).sort())
    if (typeof en.plain === 'string') expect(typeof fr.plain, `${ns}:${path} fr`).toBe('string')

    const enText = enPlural ? en.forms.other : en.plain
    const enOthers = withoutCount(placeholders(enText))
    const words = /[A-Za-z]{2,}/.test(String(enText).replace(PH, ''))
    const check = (label, v) => {
      expect(typeof v, label).toBe('string')
      if (words) expect(v, `${label} is Arabic`).toMatch(/[؀-ۿ]/)
      expect(withoutCount(placeholders(v)), `${label} placeholders`).toEqual(enOthers)
    }

    if (!enPlural && !countBase) {
      expect(Object.keys(a.forms), `${ns}:${path} has stray plural forms`).toEqual([])
      check(`${ns}:${path}`, a.plain)
      expect(placeholders(a.plain), `${ns}:${path} placeholders`).toEqual(placeholders(en.plain))
      return
    }
    if (countBase) check(`${ns}:${path} fallback`, a.plain)
    expect(Object.keys(a.forms).sort(), `${ns}:${path} needs the six Arabic forms`).toEqual([...AR_PLURAL_FORMS].sort())
    const label = LABELS.has(`${ns}:${path}`)
    // The count rules apply where en shows the number. A base whose en text never shows {{count}}
    // (the number only picks the form, e.g. a list of gateway names) must not add it in ar.
    const enShows = hasCount(enText)
    for (const f of AR_PLURAL_FORMS) {
      const v = a.forms[f]
      check(`${ns}:${path}_${f}`, v)
      if (!enShows) expect(hasCount(v), `${ns}:${path}_${f}: en does not show {{count}}`).toBe(false)
      else if (label) expect(hasCount(v), `${ns}:${path}_${f}: a label chip shows {{count}}`).toBe(true)
      else if (['few', 'many', 'other'].includes(f)) expect(hasCount(v), `${ns}:${path}_${f} shows {{count}}`).toBe(true)
      else if (f === 'zero') expect(hasCount(v) || negative(v), `${ns}:${path}_zero: {{count}} or a negative sentence`).toBe(true)
    }
    const vars = Object.fromEntries(enOthers.map((p) => [p, `«${p}»`]))
    for (const [n, f] of Object.entries(EXPECT)) {
      const o = { ...vars, [carrier]: Number(n), count: Number(n) }
      expect(ar.t(path, o), `${ns}:${path} at ${n}`).toBe(ar.t(`${path}_${f}`, o))
    }
  })

  it('names a count carrier only for a key in the manifest (ruling P4)', () => {
    const bases = new Set(manifest.keys.map(([ns, path]) => `${ns}:${path}`))
    expect(Object.keys(CARRIERS)).toEqual(['apps:internal.revokeBound'])
    for (const k of Object.keys(CARRIERS)) expect(bases.has(k), k).toBe(true)
  })

  it('every label chip in the manifest is a plural base', () => {
    const bases = new Set(manifest.keys.map(([ns, path]) => `${ns}:${path}`))
    for (const l of LABELS) expect(bases.has(l), l).toBe(true)
  })
})
