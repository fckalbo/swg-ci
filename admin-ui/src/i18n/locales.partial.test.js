import { describe, expect, it } from 'vitest'
import { SUPPORTED_LOCALES } from './locales.js'

describe('partial console languages (F-051 / Y11)', () => {
  const full = new Set(['en-US', 'fr-FR', 'ar-SA'])
  const partial = new Set(['de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans'])

  it('marks de, es, ja, pt-BR and zh as partial', () => {
    for (const loc of SUPPORTED_LOCALES) {
      if (partial.has(loc.code)) {
        expect(loc.partial, `${loc.code} must be labelled partial`).toBe(true)
      }
      if (full.has(loc.code)) {
        expect(Boolean(loc.partial), `${loc.code} is complete`).toBe(false)
      }
    }
  })
})
