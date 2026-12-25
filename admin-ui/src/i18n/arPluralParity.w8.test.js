import { describe, expect, it } from 'vitest'
import { AR_PLURAL_FORMS, arPlaceholderProblems, arPluralParity } from './arPluralParity.js'

// CTO ruling W8 SLICE 13 COMMIT: the ar-SA parity rule must be no weaker than plain equality.
// These are the mutation proofs: each planted fault must fail.
const six = (base, text = '{{count}} x') => Object.fromEntries(AR_PLURAL_FORMS.map((f) => [`${base}_${f}`, text]))

const en = {
  'a.title': 'Title',
  'a.pcs_one': '{{count}} PC',
  'a.pcs_other': '{{count}} PCs',
  'a.more': '+{{count}} more',
  'a.limit.too_many': 'At most 20 phrases.',
}
const goodAr = {
  'a.title': 'عنوان',
  ...six('a.pcs'),
  'a.more': '+{{count}}',
  ...six('a.more', '+{{count}}'),
  'a.limit.too_many': 'عشرون عبارة على الأكثر.',
}

describe('ar-SA plural parity (W8 slice 13)', () => {
  it('accepts the six forms for an en _one/_other base and the optional six for an unsuffixed {{count}} key', () => {
    expect(arPluralParity(en, goodAr)).toEqual({ missing: [], extra: [] })
  })

  it('accepts an unsuffixed {{count}} key with no Arabic forms (shipped keys today)', () => {
    const ar = { ...goodAr }
    for (const f of AR_PLURAL_FORMS) delete ar[`a.more_${f}`]
    expect(arPluralParity(en, ar)).toEqual({ missing: [], extra: [] })
  })

  it('treats an en key that merely ends in a form word (too_many) as an ordinary key', () => {
    const ar = { ...goodAr }
    delete ar['a.limit.too_many']
    expect(arPluralParity(en, ar).missing).toEqual(['a.limit.too_many'])
  })

  it('fails on a planted extra ar key', () => {
    expect(arPluralParity(en, { ...goodAr, 'a.planted': 'زائد' }).extra).toEqual(['a.planted'])
  })

  it('fails on a missing plural form of an en _one/_other base', () => {
    const ar = { ...goodAr }
    delete ar['a.pcs_few']
    expect(arPluralParity(en, ar).missing).toEqual(['a.pcs_few'])
  })

  it('fails on a partial set of optional forms for an unsuffixed {{count}} key', () => {
    const ar = { ...goodAr }
    delete ar['a.more_two']
    expect(arPluralParity(en, ar).missing).toEqual(['a.more_two'])
  })

  it('fails on a stray plural suffix on a non-plural base', () => {
    const r = arPluralParity(en, { ...goodAr, 'a.title_few': 'عناوين' })
    expect(r.extra).toEqual(['a.title_few'])
  })

  it('fails when ar keeps only the en pair instead of the six forms', () => {
    const ar = { ...goodAr }
    for (const f of ['zero', 'two', 'few', 'many']) delete ar[`a.pcs_${f}`]
    expect(arPluralParity(en, ar).missing).toEqual(['a.pcs_few', 'a.pcs_many', 'a.pcs_two', 'a.pcs_zero'])
  })

  it('fails when ar drops the unsuffixed fallback of a {{count}} key', () => {
    const ar = { ...goodAr }
    delete ar['a.more']
    expect(arPluralParity(en, ar).missing).toEqual(['a.more'])
  })

  it('takes plural bases from en only: ar six forms for a base en does not pluralise are extra', () => {
    const r = arPluralParity({ 'a.title': 'Title' }, { 'a.title': 'عنوان', ...six('a.title', 'عنوان') })
    expect(r.extra).toEqual(AR_PLURAL_FORMS.map((f) => `a.title_${f}`).sort())
  })
})

// CTO ruling W8 SLICE 13 TEST CHANGES, P2: mutation proofs for the ar placeholder rule.
describe('arPlaceholderProblems', () => {
  const en = { 'a.pcs_one': '{{count}} PC of {{name}}', 'a.pcs_other': '{{count}} PCs of {{name}}', 'a.title': 'Hi {{name}}' }
  const ok = {
    'a.pcs_zero': 'لا حواسيب لدى {{name}}',
    'a.pcs_one': 'حاسوب واحد لدى {{name}}',
    'a.pcs_two': 'حاسوبان لدى {{name}}',
    'a.pcs_few': '{{count}} حواسيب لدى {{name}}',
    'a.pcs_many': '{{count}} حاسوبًا لدى {{name}}',
    'a.pcs_other': '{{count}} حاسوب لدى {{name}}',
    'a.title': 'مرحبًا {{name}}',
  }
  it('accepts {{count}} dropped in _one/_two, and in a negative _zero', () => {
    expect(arPlaceholderProblems(en, ok)).toEqual([])
  })
  it('fails on a dropped {{name}} in _one', () => {
    expect(arPlaceholderProblems(en, { ...ok, 'a.pcs_one': 'حاسوب واحد' })).toEqual([expect.stringMatching(/^a\.pcs_one:/)])
  })
  it('fails on {{count}} dropped in _few', () => {
    expect(arPlaceholderProblems(en, { ...ok, 'a.pcs_few': 'حواسيب لدى {{name}}' })).toEqual([expect.stringMatching(/^a\.pcs_few:/)])
  })
  it('fails on {{count}} dropped in a _zero that is not a negative sentence', () => {
    expect(arPlaceholderProblems(en, { ...ok, 'a.pcs_zero': 'حواسيب لدى {{name}}' })).toEqual([expect.stringMatching(/^a\.pcs_zero:/)])
  })
  it('fails when ar adds a placeholder', () => {
    expect(arPlaceholderProblems(en, { ...ok, 'a.pcs_other': '{{count}} حاسوب لدى {{name}} {{site}}' })).toEqual([expect.stringMatching(/^a\.pcs_other:/)])
  })
  it('fails on a dropped placeholder in a plain key', () => {
    expect(arPlaceholderProblems(en, { ...ok, 'a.title': 'مرحبًا' })).toEqual([expect.stringMatching(/^a\.title:/)])
  })
})

