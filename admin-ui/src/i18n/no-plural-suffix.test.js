import { describe, expect, it } from 'vitest'
import i18n from './index.js'

// FINDING W8-I18N-OLD-PLURAL-SUFFIX: i18next 26 reads only the CLDR forms
// (_zero, _one, _two, _few, _many, _other). It ignores the old "_plural"
// suffix, so a key that used it showed the singular for every count
// ("Expires in 12 day"). No locale may carry that suffix again.
const localeModules = import.meta.glob('./locales/*/*.json', { eager: true })

/** Every leaf path in one locale file that ends in "_plural". */
export function oldPluralKeys(obj, prefix = '') {
  /** @type {string[]} */
  const out = []
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) out.push(...oldPluralKeys(v, p))
    else if (k.endsWith('_plural')) out.push(p)
  }
  return out
}

describe('no old _plural suffix in any locale', () => {
  const files = Object.entries(localeModules)

  it('reads every locale file', () => {
    // The exact locale list, as placeholder-names.test.js; a broken glob that reads nothing must not pass.
    const locales = [...new Set(files.map(([f]) => f.split('/')[2]))].sort()
    expect(locales).toEqual(['ar-SA', 'de-DE', 'en-US', 'es-ES', 'fr-FR', 'ja-JP', 'pt-BR', 'zh-Hans'])
    expect(files.length).toBeGreaterThan(100)
  })

  it.each(files)('%s has no key ending in _plural', (_file, mod) => {
    const data = /** @type {{ default: Record<string, unknown> }} */ (mod).default
    expect(oldPluralKeys(data)).toEqual([])
  })

  it('catches the old suffix at any depth (proof the check can fail)', () => {
    expect(oldPluralKeys({ billing: { expiresInDays: 'a', expiresInDays_plural: 'b' } })).toEqual([
      'billing.expiresInDays_plural',
    ])
    expect(oldPluralKeys({ n_plural: 'x' })).toEqual(['n_plural'])
    expect(oldPluralKeys({ n_one: 'x', n_other: 'y', plural: 'z' })).toEqual([])
  })

  it('the shipped plural keys now read right at 1 and at 12', () => {
    const sys = i18n.getFixedT('en-US', 'system')
    expect(sys('billing.expiresInDays', { count: 1 })).toBe('Expires in 1 day')
    expect(sys('billing.expiresInDays', { count: 12 })).toBe('Expires in 12 days')
    expect(i18n.getFixedT('en-US', 'dataleaks')('findingSampleCount', { count: 2 })).toBe('2 masked samples')
  })
})
