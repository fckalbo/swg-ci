import { describe, expect, it } from 'vitest'
import { flatStrings, placeholderNameProblems } from './placeholderNames.js'

// CTO FINDING W8-I18N-PLACEHOLDER-TRANSLATED (fr, ar) and -TRANSLATED-OTHER (every other locale):
// a translated value must use only en's placeholder names.
const modules = import.meta.glob('./locales/*/*.json', { eager: true })
const LOCALES = [...new Set(Object.keys(modules).map((p) => p.split('/')[2]))].filter((l) => l !== 'en-US').sort()
const byLang = (lang) => Object.entries(modules).filter(([p]) => p.includes(`/${lang}/`))
const ns = (p) => p.split('/').pop().replace('.json', '')

describe('locale placeholder names', () => {
  const en = Object.fromEntries(byLang('en-US').map(([p, m]) => [ns(p), flatStrings(m.default)]))
  it('reads every namespace and every locale', () => {
    expect(Object.keys(en).length).toBeGreaterThan(10)
    expect(LOCALES).toEqual(['ar-SA', 'de-DE', 'es-ES', 'fr-FR', 'ja-JP', 'pt-BR', 'zh-Hans'])
  })
  for (const lang of LOCALES) {
    it(`${lang} uses only en placeholder names, all ASCII`, () => {
      const problems = []
      for (const [p, m] of byLang(lang)) {
        const enNs = en[ns(p)]
        if (!enNs) continue
        problems.push(...placeholderNameProblems(enNs, flatStrings(m.default)).map((x) => `${ns(p)}.${x}`))
      }
      expect(problems).toEqual([])
    })
  }
})

describe('placeholderNameProblems (mutation proofs)', () => {
  const en = { 'p.page': 'Page {{page}} of {{total}}', 'p.n_one': '{{count}} PC', 'p.n_other': '{{count}} PCs' }
  it('accepts matching names, plural forms and a dropped name', () => {
    expect(placeholderNameProblems(en, { 'p.page': 'صفحة {{page}} من {{total}}', 'p.n_two': 'حاسوبان', 'p.n_few': '{{count}} حواسيب' })).toEqual([])
  })
  it('fails on a translated Arabic name', () => {
    expect(placeholderNameProblems(en, { 'p.page': 'صفحة {{صفحة}} من {{total}}' })).toEqual(['p.page: {{صفحة}} is not an ASCII name'])
  })
  it('fails on a translated French name with an accent', () => {
    expect(placeholderNameProblems(en, { 'p.page': 'Page {{page}} sur {{tôtal}}' })).toEqual(['p.page: {{tôtal}} is not an ASCII name'])
  })
  it('fails on an ASCII name that en does not have', () => {
    expect(placeholderNameProblems(en, { 'p.page': 'Page {{page}} sur {{taille}}' })).toEqual(['p.page: {{taille}} is not in en'])
  })
  it('fails on a plural form whose name is not in en', () => {
    expect(placeholderNameProblems(en, { 'p.n_many': '{{n}} حاسوبًا' })).toEqual(['p.n_many: {{n}} is not in en'])
  })
})
