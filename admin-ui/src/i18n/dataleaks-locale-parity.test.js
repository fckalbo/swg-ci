import { describe, expect, it } from 'vitest'
import { arPluralParity } from './arPluralParity.js'
import en from './locales/en-US/dataleaks.json'
import fr from './locales/fr-FR/dataleaks.json'
import ar from './locales/ar-SA/dataleaks.json'
import { isDataleaksLocaleValueAllowlisted } from './dataleaks-locale-allowlist.js'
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

describe('dataleaks.json locale parity', () => {
  const enFlat = flat(en)
  const frFlat = flat(fr)
  const arFlat = flat(ar)

  it('has the same key set in en, fr, and ar', () => {
    const enKeys = Object.keys(enFlat).sort()
    expect(Object.keys(frFlat).sort()).toEqual(enKeys)
    // ar-SA has six plural forms where en has two (CTO rulings W8 SLICE 13 TEST CHANGES P1, W8 SLICE 14 ROUND 3 TESTS).
    expect(arPluralParity(enFlat, arFlat), 'ar-SA keys').toEqual({ missing: [], extra: [] })
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !isDataleaksLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !isDataleaksLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, frFlat, isDataleaksLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, arFlat, isDataleaksLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })
})
