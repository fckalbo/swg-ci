import { describe, expect, it } from 'vitest'
import { arPluralParity } from './arPluralParity.js'
import en from './locales/en-US/people.json'
import fr from './locales/fr-FR/people.json'
import ar from './locales/ar-SA/people.json'
import de from './locales/de-DE/people.json'
import es from './locales/es-ES/people.json'
import ja from './locales/ja-JP/people.json'
import pt from './locales/pt-BR/people.json'
import zh from './locales/zh-Hans/people.json'
import { isPeopleLocaleValueAllowlisted } from './people-locale-allowlist.js'
import { findEnglishFragmentCopies } from './protect-locale-english-fragments.js'

function inParityScope(path) {
  if (path.startsWith('endpoints.') || path.startsWith('windowsAgent.')) return false
  if (path.startsWith('signIn.')) return true
  if (path.startsWith('directory.')) return true
  if (path.startsWith('adminUsers.')) return true
  if (path.startsWith('passwordPolicy.')) return true
  if (path.startsWith('consoleSecurity.')) return true
  if (path.startsWith('apiTokens.')) return true
  if (path.startsWith('dev.')) return true
  if (path.startsWith('access.groups.')) return true
  if (path.startsWith('identity.')) return true
  return false
}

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

function subset(flatMap) {
  const out = {}
  for (const [path, val] of Object.entries(flatMap)) {
    if (inParityScope(path)) out[path] = val
  }
  return out
}

function windowsLoginSubset(flatMap) {
  const out = {}
  for (const [path, val] of Object.entries(flatMap)) {
    if (path.startsWith('identity.windowsLogin.')) out[path] = val
  }
  return out
}

const FULL_PARITY = [
  { id: 'fr-FR', data: fr },
  { id: 'ar-SA', data: ar },
]

/** All eight locales must carry the windowsLogin key set (W5-SSO round 2 P3). */
const ALL_LOCALES = [
  { id: 'fr-FR', data: fr },
  { id: 'ar-SA', data: ar },
  { id: 'de-DE', data: de },
  { id: 'es-ES', data: es },
  { id: 'ja-JP', data: ja },
  { id: 'pt-BR', data: pt },
  { id: 'zh-Hans', data: zh },
]

describe('people.json locale parity (People domain strings)', () => {
  const enFlat = subset(flat(en))
  const enKeys = Object.keys(enFlat).sort()
  const enWindows = windowsLoginSubset(flat(en))
  const enWindowsKeys = Object.keys(enWindows).sort()

  it('has the same key set in en, fr, and ar', () => {
    expect(Object.keys(subset(flat(fr))).sort(), 'fr-FR').toEqual(enKeys)
    // ar-SA has six plural forms where en has two (CTO ruling W8 SLICE 13 TEST CHANGES, P1).
    expect(arPluralParity(enFlat, subset(flat(ar))), 'ar-SA keys').toEqual({ missing: [], extra: [] })
  })

  it('has the same identity.windowsLogin key set in all eight locales', () => {
    expect(enWindowsKeys.length).toBe(35)
    for (const { id, data } of ALL_LOCALES) {
      expect(Object.keys(windowsLoginSubset(flat(data))).sort(), id).toEqual(enWindowsKeys)
    }
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const frFlat = subset(flat(fr))
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !isPeopleLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 30).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const arFlat = subset(flat(ar))
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !isPeopleLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 30).join(', ')).toEqual([])
  })

  it('windowsLogin values in de/es/ja/pt/zh must not copy en-US verbatim', () => {
    for (const { id, data } of [
      { id: 'de-DE', data: de },
      { id: 'es-ES', data: es },
      { id: 'ja-JP', data: ja },
      { id: 'pt-BR', data: pt },
      { id: 'zh-Hans', data: zh },
    ]) {
      const locFlat = windowsLoginSubset(flat(data))
      const copies = []
      for (const [path, enVal] of Object.entries(enWindows)) {
        if (locFlat[path] === enVal && !isPeopleLocaleValueAllowlisted(path, enVal)) {
          copies.push(path)
        }
      }
      expect(copies, `${id}: ${copies.slice(0, 30).join(', ')}`).toEqual([])
    }
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, subset(flat(fr)), isPeopleLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 30).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, subset(flat(ar)), isPeopleLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 30).join(', ')).toEqual([])
  })
})
