import { describe, expect, it } from 'vitest'
import { frPluralParity } from './frPluralParity.js'
import en from './locales/en-US/views.json'
import fr from './locales/fr-FR/views.json'
import ar from './locales/ar-SA/views.json'
import de from './locales/de-DE/views.json'
import es from './locales/es-ES/views.json'
import pt from './locales/pt-BR/views.json'
import ja from './locales/ja-JP/views.json'
import zh from './locales/zh-Hans/views.json'
import { findEnglishFragmentCopies } from './protect-locale-english-fragments.js'
import { arPluralParity } from './arPluralParity.js'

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

const allowExact = new Set([
  'views.noc.short',
  'views.soc.short',
  'soc.casesHonestyDetail',
])

function allowlisted(path, value) {
  if (allowExact.has(path)) return true
  if (value.length <= 3) return true
  if (/\bOne Story\b|\bSOC\b|\bNOC\b|\bDLP\b|\bSIEM\b|\bHA\b|\bTPM\b|\bCISO\b|\bCPU\b|\bRAM\b|\bIP\b/.test(value)) {
    // Shared product tokens may appear in FR/AR titles.
    if (path.startsWith('tiles.') || path.startsWith('views.')) return true
  }
  return false
}

describe('views.json locale parity (W4-VIEWS)', () => {
  const enFlat = flat(en)
  const locales = { 'fr-FR': fr, 'ar-SA': ar, 'de-DE': de, 'es-ES': es, 'pt-BR': pt, 'ja-JP': ja, 'zh-Hans': zh }

  it('has the same key set in all eight locales', () => {
    const enKeys = Object.keys(enFlat).sort()
    for (const [name, loc] of Object.entries(locales)) {
      // ar-SA has six plural forms where en has two (CTO rulings W8 SLICE 13 TEST CHANGES P1, W8 SLICE 14 VITEST STOP).
      if (name === 'ar-SA') expect(arPluralParity(enFlat, flat(loc)), name).toEqual({ missing: [], extra: [] })
      // fr-FR may add base_one + base_other where en's base holds {{count}} (CTO ruling W8 SLICE 14 ROUND 3 TESTS).
      else if (name === 'fr-FR') expect(frPluralParity(enFlat, flat(loc)), name).toEqual({ missing: [], extra: [] })
      else expect(Object.keys(flat(loc)).sort(), name).toEqual(enKeys)
    }
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const frFlat = flat(fr)
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !allowlisted(path, enVal)) copies.push(path)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const arFlat = flat(ar)
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !allowlisted(path, enVal)) copies.push(path)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, flat(fr), allowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, flat(ar), allowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })
})
