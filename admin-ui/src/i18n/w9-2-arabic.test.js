import { describe, expect, it } from 'vitest'
import ar from './locales/ar-SA/people.json'
import en from './locales/en-US/people.json'

// W9-2 (metrics for your monitoring): the Arabic strings, approved under delegation (RULING W9
// RELEASE NOTES D1) with three edits, pinned below. Keys: adminUsers.resetMetricsTokens,
// apiTokens.metrics.* (W9-4 reuses adminUsers.resetMetricsTokens). Every one exists, is Arabic,
// and keeps the placeholders of the English string.
export const W9_2_ARABIC_KEYS = ['adminUsers.resetMetricsTokens', 'apiTokens.metrics']

// The three values the ruling changed: no gender ("this account"), and the singular "you".
const RULED = {
  'adminUsers.resetMetricsTokens': 'تتوقف الآن {{count}} من تدفقات المقاييس لدى العميل التي يملكها {{username}}: تُلغى رموز المقاييس الخاصة بهذا الحساب مع كلمة المرور. سلّم فريق المراقبة رمزاً جديداً بعد إعادة التعيين.',
  'apiTokens.metrics.purposeMetrics': 'مقاييس لنظام المراقبة لديك',
  'apiTokens.metrics.sampleJob': 'مهمة الجمع لنظام Prometheus لديك',
}

function leaves(obj, prefix) {
  if (typeof obj === 'string') return [[prefix, obj]]
  return Object.entries(obj || {}).flatMap(([k, v]) => leaves(v, `${prefix}.${k}`))
}

function at(obj, path) {
  return path.split('.').reduce((o, k) => (o == null ? o : o[k]), obj)
}

describe('W9-2 Arabic strings', () => {
  for (const key of W9_2_ARABIC_KEYS) {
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

  for (const [path, value] of Object.entries(RULED)) {
    it(`${path} is the ruled value`, () => {
      expect(at(ar, path)).toBe(value)
    })
  }
})
