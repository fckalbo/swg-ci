import { describe, expect, it } from 'vitest'
import en from './locales/en-US/ai.json'
import fr from './locales/fr-FR/ai.json'
import ar from './locales/ar-SA/ai.json'
import enAdvanced from './locales/en-US/advanced.json'
import frAdvanced from './locales/fr-FR/advanced.json'
import arAdvanced from './locales/ar-SA/advanced.json'
import enLeaks from './locales/en-US/dataleaks.json'
import frLeaks from './locales/fr-FR/dataleaks.json'
import arLeaks from './locales/ar-SA/dataleaks.json'

/** @type {Set<string>} */
const ALLOW_SAME = new Set([])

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

const LOCALES = { 'en-US': en, 'fr-FR': fr, 'ar-SA': ar }
// Plan 5 also wrote doctor-row labels (advanced.json) and AI event labels (dataleaks.json): scanned whole.
const MORE = {
  'en-US advanced': enAdvanced, 'fr-FR advanced': frAdvanced, 'ar-SA advanced': arAdvanced,
  'en-US dataleaks': enLeaks, 'fr-FR dataleaks': frLeaks, 'ar-SA dataleaks': arLeaks,
}
// §12.4 and the drill (§13.2): no copy promises that nothing reaches a vendor.
const BANNED =
  /stops all leaks|chatgpt is safe|compliant|certified|fully inspected|conforme\b|certifié|nothing is sent to (a |any )?(real )?(ai )?vendor|rien n.est envoyé à (un|aucun) (vrai )?fournisseur/i

describe('ai.json locale parity', () => {
  const enFlat = flat(en)
  const frFlat = flat(fr)
  const arFlat = flat(ar)

  it('has the same key set in en, fr, and ar', () => {
    const enKeys = Object.keys(enFlat).sort()
    expect(Object.keys(frFlat).sort()).toEqual(enKeys)
    expect(Object.keys(arFlat).sort()).toEqual(enKeys)
  })

  it('fr-FR and ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (ALLOW_SAME.has(path)) continue
      if (frFlat[path] === enVal) copies.push(`fr:${path}`)
      if (arFlat[path] === enVal) copies.push(`ar:${path}`)
    }
    expect(copies, copies.join(', ')).toEqual([])
  })

  // "certificat" (a TLS certificate) stays allowed: the limits box speaks of apps that pin certificates
  it('ai.json never uses banned claims', () => {
    for (const [lang, data] of Object.entries(LOCALES)) {
      for (const [path, v] of Object.entries(flat(data))) {
        expect(v, `${lang} ${path}`).not.toMatch(BANNED)
      }
    }
  })

  it('the AI labels in advanced.json and dataleaks.json never use banned claims (row 45)', () => {
    for (const [name, data] of Object.entries(MORE)) {
      for (const [path, v] of Object.entries(flat(data))) {
        expect(v, `${name} ${path}`).not.toMatch(BANNED)
      }
    }
  })

  it('the banned list catches the vendor claim (row 46)', () => {
    expect('The drill: nothing is sent to a real AI vendor.').toMatch(BANNED)
    expect("Rien n'est envoyé à un vrai fournisseur d'IA.").toMatch(BANNED)
  })
})
