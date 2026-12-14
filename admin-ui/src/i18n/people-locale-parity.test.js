import { describe, expect, it } from 'vitest'
import en from './locales/en-US/people.json'
import fr from './locales/fr-FR/people.json'
import ar from './locales/ar-SA/people.json'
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

describe('people.json locale parity (People domain strings)', () => {
  const enFlat = subset(flat(en))
  const frFlat = subset(flat(fr))
  const arFlat = subset(flat(ar))

  it('has the same key set in en, fr, and ar', () => {
    const enKeys = Object.keys(enFlat).sort()
    expect(Object.keys(frFlat).sort()).toEqual(enKeys)
    expect(Object.keys(arFlat).sort()).toEqual(enKeys)
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !isPeopleLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 30).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !isPeopleLocaleValueAllowlisted(path, enVal)) {
        copies.push(path)
      }
    }
    expect(copies, copies.slice(0, 30).join(', ')).toEqual([])
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, frFlat, isPeopleLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 30).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, arFlat, isPeopleLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 30).join(', ')).toEqual([])
  })
})
