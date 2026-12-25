import { describe, expect, it } from 'vitest'
import { frPluralParity } from './frPluralParity.js'
import i18n from './index.js'

// CTO ruling W8 SLICE 14 ROUND 3 TESTS (option A).
const OK = { missing: [], extra: [] }
const en = { 'a.n': '{{count}} min left', 'a.plain': 'Settings', 'a.k_one': '{{count}} PC', 'a.k_other': '{{count}} PCs' }
const frBase = { 'a.n': '{{count}} min restantes', 'a.plain': 'Paramètres', 'a.k_one': '{{count}} PC', 'a.k_other': '{{count}} PC' }

describe('frPluralParity', () => {
  it('accepts the exact en key set', () => {
    expect(frPluralParity(en, frBase)).toEqual(OK)
  })

  it('accepts the pair base_one + base_other where en base holds {{count}}, base kept', () => {
    expect(frPluralParity(en, { ...frBase, 'a.n_one': '{{count}} min restante', 'a.n_other': '{{count}} min restantes' })).toEqual(OK)
  })

  it('fault 1: any other extra key fails', () => {
    expect(frPluralParity(en, { ...frBase, 'a.stray': 'x' })).toEqual({ missing: [], extra: ['a.stray'] })
    expect(frPluralParity(en, { ...frBase, 'a.n_few': 'x' })).toEqual({ missing: [], extra: ['a.n_few'] })
    // a third form on a base en already pluralises is extra too
    expect(frPluralParity(en, { ...frBase, 'a.k_zero': 'x' })).toEqual({ missing: [], extra: ['a.k_zero'] })
  })

  it('fault 2: a lone _one or _other fails', () => {
    expect(frPluralParity(en, { ...frBase, 'a.n_one': 'x' })).toEqual({ missing: [], extra: ['a.n_one'] })
    expect(frPluralParity(en, { ...frBase, 'a.n_other': 'x' })).toEqual({ missing: [], extra: ['a.n_other'] })
  })

  it('fault 3: a pair on a base whose en value has no {{count}} fails', () => {
    expect(frPluralParity(en, { ...frBase, 'a.plain_one': 'x', 'a.plain_other': 'y' })).toEqual({
      missing: [],
      extra: ['a.plain_one', 'a.plain_other'],
    })
  })

  it('fault 4: a missing key fails, the base included', () => {
    const { 'a.n': _dropped, ...noBase } = frBase
    expect(frPluralParity(en, { ...noBase, 'a.n_one': 'x', 'a.n_other': 'y' })).toEqual({
      missing: ['a.n'],
      extra: ['a.n_one', 'a.n_other'],
    })
    const { 'a.plain': _gone, ...noPlain } = frBase
    expect(frPluralParity(en, noPlain)).toEqual({ missing: ['a.plain'], extra: [] })
  })
})

describe('fr-FR reads the singular at 1 (Q-C)', () => {
  const fr = (ns) => i18n.getFixedT('fr-FR', ns)
  it.each([
    ['computers', 'codesList.timeLeftMinutes', '1 min restante', '5 min restantes'],
    ['reports', 'safeBrowser.minutes', '1 minute', '5 minutes'],
    ['system', 'settingsHub.openCount', '1 ouvert', '5 ouverts'],
  ])('%s.%s', (ns, key, one, five) => {
    expect(fr(ns)(key, { count: 1 })).toBe(one)
    expect(fr(ns)(key, { count: 5 })).toBe(five)
  })
  it('fr-FR uses the singular at 0 too (CLDR "one" covers 0 and 1)', () => {
    expect(fr('reports')('safeBrowser.minutes', { count: 0 })).toBe('0 minute')
  })
})
