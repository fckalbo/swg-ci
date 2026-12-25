import { describe, expect, it } from 'vitest'
import { readFileSync, existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { frPluralParity } from './frPluralParity.js'

const here = dirname(fileURLToPath(import.meta.url))
const locales = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

/** Keys required for Computers › Roll-out (P10) and the Add-computers code list. */
const REQUIRED_LEAF_PATHS = [
  'rollout.tab',
  'rollout.title',
  'rollout.subtitle',
  'rollout.header',
  'rollout.headerPartial',
  'rollout.legendNoInstall',
  'rollout.directoryUnavailable',
  'rollout.directoryUnavailableTitle',
  'rollout.loadError',
  'rollout.emptyTitle',
  'rollout.emptyBody',
  'rollout.cols.pc',
  'rollout.cols.ou',
  'rollout.cols.state',
  'rollout.cols.since',
  'rollout.cols.reason',
  'rollout.state.enrolled',
  'rollout.state.refused',
  'rollout.state.neverSeen',
  'rollout.reason.bad_code',
  'rollout.reason.expired_code',
  'rollout.reason.revoked_code',
  'rollout.reason.used_up_code',
  'rollout.reason.no_seats',
  'rollout.reason.rate_limited',
  'rollout.reason.licence',
  'rollout.reason.store_down',
  'codesList.title',
  'codesList.uses',
  'codesList.timeLeft',
  'codesList.timeLeftMinutes',
  'codesList.timeLeftHours',
  'codesList.timeLeftDays',
  'codesList.cancel',
  'codesList.empty',
  'codesList.state.active',
  'codesList.state.expired',
  'codesList.state.used_up',
  'codesList.state.revoked',
]

function load(locale) {
  const path = join(here, 'locales', locale, 'computers.json')
  if (!existsSync(path)) return null
  return JSON.parse(readFileSync(path, 'utf8'))
}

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

describe('W4-RO rollout + codesList keys in all eight locales', () => {
  it('every locale ships the same rollout and codesList key set as en-US', () => {
    const en = flat(load('en-US'))
    for (const path of REQUIRED_LEAF_PATHS) {
      expect(en[path], `en-US missing ${path}`).toBeTruthy()
    }
    const enKeys = Object.keys(en)
      .filter((k) => k.startsWith('rollout.') || k.startsWith('codesList.'))
      .sort()
    for (const locale of locales) {
      const data = load(locale)
      expect(data, `${locale}/computers.json missing`).toBeTruthy()
      const f = flat(data)
      const keys = Object.keys(f)
        .filter((k) => k.startsWith('rollout.') || k.startsWith('codesList.'))
        .sort()
      if (locale === 'fr-FR') {
        // fr-FR may add base_one + base_other where en's base holds {{count}} (CTO ruling W8 SLICE 14 ROUND 3 TESTS).
        const pick = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => k.startsWith('rollout.') || k.startsWith('codesList.')))
        expect(frPluralParity(pick(en), pick(f)), locale).toEqual({ missing: [], extra: [] })
      } else expect(keys, locale).toEqual(enKeys)
      for (const path of REQUIRED_LEAF_PATHS) {
        expect(f[path], `${locale} missing ${path}`).toBeTruthy()
      }
    }
  })
})
