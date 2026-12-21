import { describe, expect, it } from 'vitest'

// W7-LINUX P1a: no locale claims a working Linux or macOS agent, and every locale says the
// Linux agent is not available yet (en, fr, ar by hand; de, es, ja, pt, zh for native review).
const locales = import.meta.glob('./locales/*/*.json', { eager: true })
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function flat(obj, prefix = '') {
  const out = {}
  for (const [k, v] of Object.entries(obj || {})) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

function file(locale, ns) {
  const mod = locales[`./locales/${locale}/${ns}.json`]
  return flat(mod?.default ?? mod)
}

describe('W7-LINUX: no Linux or macOS agent claim', () => {
  it('no locale string offers a Linux or macOS download or names SystemsAgent builds', () => {
    const hits = []
    for (const [path, mod] of Object.entries(locales)) {
      for (const [key, value] of Object.entries(flat(mod?.default ?? mod))) {
        if (/SystemsAgent/i.test(value) || /download (the )?(linux|macos) agent/i.test(value)) {
          hits.push(`${path}:${key}`)
        }
      }
    }
    expect(hits).toEqual([])
  })

  it('every locale says the Linux agent is not available yet', () => {
    expect(file('en-US', 'computers')['agent.linuxNotAvailable']).toBe('Linux agent: not available yet')
    for (const locale of LOCALES) {
      const v = file(locale, 'computers')['agent.linuxNotAvailable']
      expect(v, locale).toBeTruthy()
      expect(v, locale).toMatch(/Linux/)
    }
  })

  // W7-LINUX R2: the Computers drawer names what the PC's operating system cannot do yet.
  it('every locale says "not supported on this system yet" (en, fr, ar by hand)', () => {
    expect(file('en-US', 'computers')['detail.unsupportedOsTitle']).toBe('Not supported on this system yet')
    expect(file('fr-FR', 'computers')['detail.unsupportedOsTitle']).toBe('Pas encore pris en charge sur ce système')
    expect(file('ar-SA', 'computers')['detail.unsupportedOsTitle']).toBe('غير مدعوم على هذا النظام بعد')
    for (const locale of LOCALES) {
      const c = file(locale, 'computers')
      expect(c['detail.unsupportedOsTitle'], locale).toBeTruthy()
      expect(c['detail.unsupportedOsBody'], locale).toBeTruthy()
    }
  })
})
