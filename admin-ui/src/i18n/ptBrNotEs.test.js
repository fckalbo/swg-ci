import { describe, expect, it } from 'vitest'
import pt from './locales/pt-BR/people.json'
import es from './locales/es-ES/people.json'

const NAMESPACES = ['signIn', 'adminUsers', 'consoleSecurity', 'apiTokens', 'passwordPolicy']

/** Proper nouns / product tokens allowed to match across locales. */
const ALLOW_IDENTICAL = /^(Amastan|AI-SWG|otpauth|QR|UPN|SSO|AD)$/i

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

function isExempt(value) {
  const v = String(value).trim()
  if (!v) return true
  if (/^[\d\s.,:;_\-–—/\\%+()]+$/.test(v)) return true
  if (ALLOW_IDENTICAL.test(v)) return true
  // Interpolation-only shells
  if (/^\{\{[^}]+\}\}$/.test(v)) return true
  return false
}

describe('pt-BR must not copy es-ES for W2-F people namespaces', () => {
  it('fails when a pt-BR value is identical to es-ES (except nouns/numbers)', () => {
    const ptFlat = flat(Object.fromEntries(NAMESPACES.map((n) => [n, pt[n]])))
    const esFlat = flat(Object.fromEntries(NAMESPACES.map((n) => [n, es[n]])))
    const offenders = []
    for (const [path, ptVal] of Object.entries(ptFlat)) {
      const esVal = esFlat[path]
      if (esVal == null) continue
      if (isExempt(ptVal)) continue
      if (ptVal === esVal) offenders.push(path)
    }
    expect(offenders, offenders.slice(0, 40).join(', ')).toEqual([])
  })
})
