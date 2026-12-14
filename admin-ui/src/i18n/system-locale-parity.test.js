import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import en from './locales/en-US/system.json'
import fr from './locales/fr-FR/system.json'
import ar from './locales/ar-SA/system.json'
import { isProtectLocaleValueAllowlisted } from './protect-locale-allowlist.js'
import { findEnglishFragmentCopies } from './protect-locale-english-fragments.js'

const SYSTEM_ROOT = path.join(import.meta.dirname, '../features/system')

function walk(dir, keys) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name)
    if (ent.isDirectory()) walk(p, keys)
    else if (/\.(jsx|js|tsx|ts)$/.test(ent.name)) {
      const text = fs.readFileSync(p, 'utf8')
      for (const m of text.matchAll(/\bt\(\s*['"`]([^'"`]+)['"`]/g)) keys.add(m[1])
    }
  }
}

/** @type {Set<string>} */
const usedKeys = new Set()
walk(SYSTEM_ROOT, usedKeys)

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

const enFlat = flat(en)
const frFlat = flat(fr)
const arFlat = flat(ar)

const parityKeys = [...usedKeys]
  .filter((k) => !k.includes('${'))
  .sort()

describe('system.json Ksar locale parity', () => {
  it('features/system t() keys exist in en-US system.json', () => {
    const missing = parityKeys.filter((k) => !(k in enFlat))
    expect(missing, missing.slice(0, 30).join(', ')).toEqual([])
  })

  it('has the same key set in en, fr, and ar for keys used under features/system', () => {
    const subsetEn = Object.fromEntries(parityKeys.map((k) => [k, enFlat[k]]))
    const subsetFr = Object.fromEntries(parityKeys.map((k) => [k, frFlat[k]]))
    const subsetAr = Object.fromEntries(parityKeys.map((k) => [k, arFlat[k]]))
  const enKeys = Object.keys(subsetEn).sort()
    expect(Object.keys(subsetFr).sort()).toEqual(enKeys)
    expect(Object.keys(subsetAr).sort()).toEqual(enKeys)
    const missingFr = enKeys.filter((k) => subsetFr[k] == null || subsetFr[k] === '')
    const missingAr = enKeys.filter((k) => subsetAr[k] == null || subsetAr[k] === '')
    expect(missingFr, missingFr.slice(0, 20).join(', ')).toEqual([])
    expect(missingAr, missingAr.slice(0, 20).join(', ')).toEqual([])
  })

  it('fr-FR values must not copy en-US verbatim for system feature keys', () => {
    const copies = []
    for (const key of parityKeys) {
      const enVal = enFlat[key]
      if (frFlat[key] === enVal && enVal && !isProtectLocaleValueAllowlisted(key, enVal)) copies.push(key)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim for system feature keys', () => {
    const copies = []
    for (const key of parityKeys) {
      const enVal = enFlat[key]
      if (arFlat[key] === enVal && enVal && !isProtectLocaleValueAllowlisted(key, enVal)) copies.push(key)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const enSubset = Object.fromEntries(parityKeys.map((k) => [k, enFlat[k]]))
    const frSubset = Object.fromEntries(parityKeys.map((k) => [k, frFlat[k]]))
    const hits = findEnglishFragmentCopies(enSubset, frSubset, isProtectLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const enSubset = Object.fromEntries(parityKeys.map((k) => [k, enFlat[k]]))
    const arSubset = Object.fromEntries(parityKeys.map((k) => [k, arFlat[k]]))
    const hits = findEnglishFragmentCopies(enSubset, arSubset, isProtectLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })
})
