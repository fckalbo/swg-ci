import { describe, expect, it } from 'vitest'
import { frPluralParity } from './frPluralParity.js'
import en from './locales/en-US/overview.json'
import fr from './locales/fr-FR/overview.json'
import ar from './locales/ar-SA/overview.json'
import { arPlaceholderProblems, arPluralParity } from './arPluralParity.js'

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(obj || {})) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

const enC = flat(en.console)
const frC = flat(fr.console)
const arC = flat(ar.console)

describe('W8C console copy: en / fr / ar and honesty (spec §7, §10)', () => {
  it('has the console block in all three locales with the same keys', () => {
    expect(Object.keys(enC).length).toBeGreaterThan(50)
    // fr-FR may add base_one + base_other where en's base holds {{count}} (CTO ruling W8 SLICE 14 ROUND 3 TESTS).
    expect(frPluralParity(enC, frC), 'fr-FR keys').toEqual({ missing: [], extra: [] })
    // ar-SA has six plural forms where en has two (CTO ruling W8 SLICE 13 TEST CHANGES, P1).
    expect(arPluralParity(enC, arC), 'ar-SA keys').toEqual({ missing: [], extra: [] })
  })

  it('uses placeholders, never string concatenation markers, in every locale', () => {
    for (const [k, v] of Object.entries(enC)) {
      const names = [...v.matchAll(/\{\{(\w+)\}\}/g)].map((x) => x[1]).sort()
      expect([...frC[k].matchAll(/\{\{(\w+)\}\}/g)].map((x) => x[1]).sort(), `fr ${k}`).toEqual(names)
    }
    // ar: exact placeholders, except {{count}} in _one/_two and a negative _zero (ruling P2).
    expect(arPlaceholderProblems(enC, arC)).toEqual([])
  })

  it('never says data-leak flags are blocked or prevented (detect and flag only)', () => {
    const dlp = Object.entries(enC).filter(([k]) => /dlp/i.test(k))
    expect(dlp.length).toBeGreaterThan(0)
    for (const [k, v] of dlp) expect(v, k).not.toMatch(/\bblock(ed|s)?\b|\bprevent/i)
  })

  it('names investigation cases as the start, and planes one at a time', () => {
    expect(enC['widget.cases_open.title']).toBe('Investigation cases (start)')
    const planes = Object.entries(enC).filter(([k]) => k.startsWith('health.plane.'))
    for (const [, v] of planes) expect(v).not.toMatch(/Both planes|Network|Appliance IP/i)
  })

  it('says "Not measured" and "Check not set up" in plain words', () => {
    expect(enC['kpi.notMeasured']).toBe('Not measured')
    expect(enC['health.status.not-set-up']).toBe('Check not set up')
  })
})
