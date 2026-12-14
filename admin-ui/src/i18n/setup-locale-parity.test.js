import { describe, expect, it } from 'vitest'
import en from './locales/en-US/setup.json'
import fr from './locales/fr-FR/setup.json'
import ar from './locales/ar-SA/setup.json'

const ALLOWLIST = new Set([
  'onboarding.title',
  'license.unknownPack',
  'network.dhcp',
  'network.modeDhcp',
  'trial.countdown',
  'firstPc.serverUrl',
  'done.adminUi',
  'done.enrollUrl',
  'done.proxy',
])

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

describe('setup.json locale parity', () => {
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
      if (frFlat[path] === enVal && !ALLOWLIST.has(path)) copies.push(path)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !ALLOWLIST.has(path)) copies.push(path)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })
})
