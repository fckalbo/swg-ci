import { describe, expect, it } from 'vitest'
import en from './locales/en-US/advanced.json'
import fr from './locales/fr-FR/advanced.json'
import ar from './locales/ar-SA/advanced.json'

/** @type {Set<string>} */
const ALLOW_SAME = new Set(['packs.urlvetTitle', 'packs.acceptWord', 'runbooks.catalogHint'])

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

describe('advanced.json locale parity', () => {
  const enFlat = flat(en)
  const frFlat = flat(fr)
  const arFlat = flat(ar)

  it('has the same key set in en, fr, and ar', () => {
    const enKeys = Object.keys(enFlat).sort()
    expect(Object.keys(frFlat).sort()).toEqual(enKeys)
    expect(Object.keys(arFlat).sort()).toEqual(enKeys)
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !ALLOW_SAME.has(path)) copies.push(path)
    }
    expect(copies, copies.slice(0, 15).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !ALLOW_SAME.has(path)) copies.push(path)
    }
    expect(copies, copies.slice(0, 15).join(', ')).toEqual([])
  })
})
