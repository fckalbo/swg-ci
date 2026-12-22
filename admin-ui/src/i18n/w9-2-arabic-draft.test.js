import { describe, expect, it } from 'vitest'
import ar from './locales/ar-SA/people.json'
import en from './locales/en-US/people.json'

// W9-2 (metrics for your monitoring): the Arabic strings below are a DRAFT FOR NATIVE REVIEW.
// en-US and fr-FR are final; a native Arabic reviewer signs these off before the release text
// freezes. Keys: adminUsers.resetMetricsTokens, apiTokens.metrics.* (W9-4 reuses
// adminUsers.resetMetricsTokens). This test pins that every one exists, is Arabic, and keeps the
// placeholders of the English string.
export const W9_2_ARABIC_DRAFT_KEYS = ['adminUsers.resetMetricsTokens', 'apiTokens.metrics']

function leaves(obj, prefix) {
  if (typeof obj === 'string') return [[prefix, obj]]
  return Object.entries(obj || {}).flatMap(([k, v]) => leaves(v, `${prefix}.${k}`))
}

function at(obj, path) {
  return path.split('.').reduce((o, k) => (o == null ? o : o[k]), obj)
}

describe('W9-2 Arabic draft strings (native review pending)', () => {
  for (const key of W9_2_ARABIC_DRAFT_KEYS) {
    it(`${key} is Arabic and keeps the placeholders`, () => {
      const enLeaves = leaves(at(en, key), key)
      expect(enLeaves.length).toBeGreaterThan(0)
      for (const [path, enText] of enLeaves) {
        const arText = at(ar, path)
        expect(typeof arText, path).toBe('string')
        expect(arText, path).toMatch(/[\u0600-\u06FF]/)
        for (const ph of enText.match(/{{\w+}}/g) || []) expect(arText, `${path} ${ph}`).toContain(ph)
      }
    })
  }
})
