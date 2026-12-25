import { readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { I18N_NAMESPACES } from './index.js'
import { arPluralParity } from './arPluralParity.js'
import { frPluralParity } from './frPluralParity.js'

const localeModules = import.meta.glob('./locales/{en-US,fr-FR,ar-SA}/*.json', { eager: true })
const SRC = join(dirname(fileURLToPath(import.meta.url)), '..')

/** Namespaces rewritten for Ksar — leftover English keys were deleted, so full key-set match is required. */
const STRICT_NAMESPACES = [
  'overview',
  'views',
  'protect',
  'apps',
  'dataleaks',
  'reports',
  'setup',
  'computers',
  'advanced',
  'ai',
]

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  if (!obj || typeof obj !== 'object') return out
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

function load(lang, ns) {
  const path = `./locales/${lang}/${ns}.json`
  const mod = localeModules[path]
  if (!mod) return null
  return /** @type {{ default: Record<string, unknown> }} */ (mod).default
}

function merged(lang) {
  /** @type {Record<string, string>} */
  const out = {}
  for (const ns of I18N_NAMESPACES) {
    Object.assign(out, flat(load(lang, ns)))
  }
  return out
}

function walkJs(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    if (name === 'i18n' || name === 'dev' || name.startsWith('.')) continue
    const full = join(dir, name)
    const st = statSync(full)
    if (st.isDirectory()) walkJs(full, acc)
    else if (/\.(jsx?|tsx?)$/.test(name) && !name.includes('.test.')) acc.push(full)
  }
  return acc
}

function usedKeys() {
  const keys = new Set()
  for (const file of walkJs(SRC)) {
    const text = readFileSync(file, 'utf8')
    for (const m of text.matchAll(/\bt\(\s*['"`]([^'"`$]+)['"`]/g)) {
      const raw = m[1]
      if (!raw || raw.includes('${')) continue
      const key = raw.includes(':') ? raw.slice(raw.indexOf(':') + 1) : raw
      if (!key.includes('.')) continue
      keys.add(key)
    }
  }
  return [...keys].sort()
}

describe('en-US / fr-FR / ar-SA key sets', () => {
  it.each(STRICT_NAMESPACES)('%s has the same keys in en, fr, and ar', (ns) => {
    const en = load('en-US', ns)
    const fr = load('fr-FR', ns)
    const ar = load('ar-SA', ns)
    expect(en, `missing en-US/${ns}.json`).toBeTruthy()
    expect(fr, `missing fr-FR/${ns}.json`).toBeTruthy()
    expect(ar, `missing ar-SA/${ns}.json`).toBeTruthy()
    const enKeys = Object.keys(flat(en)).sort()
    // fr-FR may add base_one + base_other where en's base holds {{count}} (CTO ruling W8 SLICE 14 ROUND 3 TESTS).
    expect(frPluralParity(flat(en), flat(fr)), `${ns} fr-FR keys`).toEqual({ missing: [], extra: [] })
    // CTO ruling W8 SLICE 13 COMMIT: ar-SA matches en except that an en plural base appears as the six
    // Arabic forms (bases taken from en only). Any other extra or missing key still fails.
    expect(arPluralParity(flat(en), flat(ar)), `${ns} ar-SA keys`).toEqual({ missing: [], extra: [] })
  })

  it('every t() key used in src exists in en, fr, and ar', () => {
    const en = merged('en-US')
    const fr = merged('fr-FR')
    const ar = merged('ar-SA')
    const missing = []
    for (const key of usedKeys()) {
      if (!(key in en)) missing.push(`en:${key}`)
      if (!(key in fr)) missing.push(`fr:${key}`)
      if (!(key in ar)) missing.push(`ar:${key}`)
    }
    expect(missing, missing.slice(0, 40).join(', ')).toEqual([])
  })
})
