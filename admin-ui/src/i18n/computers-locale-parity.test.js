import { describe, expect, it } from 'vitest'
import { frPluralParity } from './frPluralParity.js'
import en from './locales/en-US/computers.json'
import fr from './locales/fr-FR/computers.json'
import ar from './locales/ar-SA/computers.json'
import { isComputersLocaleValueAllowlisted } from './computers-locale-allowlist.js'
import { findEnglishFragmentCopies } from './protect-locale-english-fragments.js'

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

describe('computers.json locale parity', () => {
  const enFlat = flat(en)
  const frFlat = flat(fr)
  const arFlat = flat(ar)

  it('has the same key set in en, fr, and ar', () => {
    const enKeys = Object.keys(enFlat).sort()
    // fr-FR may add base_one + base_other where en's base holds {{count}} (CTO ruling W8 SLICE 14 ROUND 3 TESTS).
    expect(frPluralParity(enFlat, frFlat), 'fr-FR keys').toEqual({ missing: [], extra: [] })
    expect(Object.keys(arFlat).sort()).toEqual(enKeys)
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !isComputersLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !isComputersLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, frFlat, isComputersLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, arFlat, isComputersLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })
})
