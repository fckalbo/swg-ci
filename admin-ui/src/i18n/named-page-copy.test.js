import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import i18n from './index.js'

// FINDING W11-S3-PAGE-NAME (CTO): a text that names the Service status page names it by that locale's menu
// label (common nav2.status), never by an older name such as fr "Statut des services". The check is keyed on
// en: every en value that says "Service status" must carry the fr and ar menu label in the same key.
const SRC = path.join(import.meta.dirname, '..')
const LOCALES_DIR = path.join(import.meta.dirname, 'locales')

/** Keys no page reads (W8-ORPHAN-LOCALE-KEYS, after the cut; CTO: do not edit them in the sweep). A test below
 * fails as soon as code reads one, so the exemption ends when the key is used. */
export const ORPHANS = ['system.health.serviceStatus', 'system.health.intro', 'system.systemHealth.advancedLink']

/** @param {string} loc */
function flat(loc) {
  /** @type {Record<string, string>} */
  const out = {}
  for (const file of fs.readdirSync(path.join(LOCALES_DIR, loc))) {
    const walk = (o, p) => {
      for (const [k, v] of Object.entries(o)) {
        if (v && typeof v === 'object') walk(v, `${p}.${k}`)
        else if (typeof v === 'string') out[`${p}.${k}`] = v
      }
    }
    walk(JSON.parse(fs.readFileSync(path.join(LOCALES_DIR, loc, file), 'utf8')), file.replace(/\.json$/, ''))
  }
  return out
}

/**
 * @param {Record<string, string>} en
 * @param {Record<string, Record<string, string>>} others locale → flat values
 * @param {Record<string, string>} labels locale → the nav2.status label
 * @param {string[]} exempt
 */
export function namedPageProblems(en, others, labels, exempt) {
  const out = []
  for (const [key, value] of Object.entries(en)) {
    if (!value.includes(labels['en-US']) || exempt.includes(key)) continue
    for (const [loc, values] of Object.entries(others)) {
      const v = values[key]
      if (v !== undefined && !v.includes(labels[loc])) out.push(`${loc} ${key}: does not name "${labels[loc]}"`)
    }
  }
  return out
}

/** RULING (CTO) W8 SWEEP EXTENSION: the old page name as a bare word. The noun stays ("Health of the gateway
 * copies", "Health checks", "Santé des services", lowercase fr "santé"); the page is named by nav2.status, and
 * once en names it, namedPageProblems makes fr and ar name it too. */
export const OLD_PAGE_WORD = { 'en-US': /\bHealth\b(?! checks?\b| of\b)/, 'fr-FR': /(?<!\p{L})Santé(?!\p{L})(?! (?:des|du|de)\b| ?d’)/u }

/**
 * @param {Record<string, string>} values
 * @param {RegExp} rx
 * @param {string[]} exempt
 */
export function oldPageWordProblems(values, rx, exempt) {
  return Object.entries(values)
    .filter(([key, value]) => !exempt.includes(key) && rx.test(value))
    .map(([key, value]) => `${key}: ${value}`)
}

const LABELS = Object.fromEntries(['en-US', 'fr-FR', 'ar-SA'].map((loc) => [loc, i18n.getResource(loc, 'common', 'nav2.status')]))

describe('copy that names the Service status page', () => {
  const en = flat('en-US')
  const others = { 'fr-FR': flat('fr-FR'), 'ar-SA': flat('ar-SA') }

  it('reads the menu labels', () => {
    expect(LABELS).toEqual({ 'en-US': 'Service status', 'fr-FR': 'État des services', 'ar-SA': 'صحة الخدمة' })
    expect(Object.values(en).filter((v) => v.includes('Service status')).length).toBeGreaterThanOrEqual(30)
  })

  it('names it by the fr and ar menu label wherever en does', () => {
    expect(namedPageProblems(en, others, LABELS, ORPHANS)).toEqual([])
  })

  it('never names the page by its old name (Health / Santé)', () => {
    expect(oldPageWordProblems(en, OLD_PAGE_WORD['en-US'], ORPHANS)).toEqual([])
    expect(oldPageWordProblems(others['fr-FR'], OLD_PAGE_WORD['fr-FR'], ORPHANS)).toEqual([])
  })

  it('fails on the old page word, not on the noun (proof the check can fail)', () => {
    const rxEn = OLD_PAGE_WORD['en-US']
    const rxFr = OLD_PAGE_WORD['fr-FR']
    expect(oldPageWordProblems({ k: 'Health and alerts keep working.' }, rxEn, [])).toEqual(['k: Health and alerts keep working.'])
    expect(oldPageWordProblems({ k: 'Ouvrez Santé et suivez la bannière.' }, rxFr, [])).toHaveLength(1)
    expect(oldPageWordProblems({ k: 'un appareil en bonne santé' }, rxFr, [])).toEqual([])
    expect(oldPageWordProblems({ a: 'Health of the gateway copies.', b: 'Health checks are not blocked.', c: 'Health check' }, rxEn, [])).toEqual([])
    expect(oldPageWordProblems({ a: 'Santé des passerelles', b: 'Santé du transfert SIEM' }, rxFr, [])).toEqual([])
    expect(oldPageWordProblems({ k: 'Health → Background jobs' }, rxEn, ['k'])).toEqual([])
  })

  it('exempts only keys that no code reads', () => {
    const files = []
    const walk = (dir) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, ent.name)
        if (ent.isDirectory()) {
          if (ent.name !== 'locales') walk(p)
        } else if (/\.jsx?$/.test(ent.name) && !/\.test\.jsx?$/.test(ent.name)) files.push(p)
      }
    }
    walk(SRC)
    const code = files.map((f) => fs.readFileSync(f, 'utf8')).join('\n')
    for (const key of ORPHANS) {
      const leaf = key.split('.').slice(1).join('.')
      expect(en[key], key).toBeDefined()
      expect(code.includes(leaf), `${leaf} is read: remove it from ORPHANS`).toBe(false)
    }
  })

  it('fails on an older page name (proof the check can fail)', () => {
    const planted = { 'fr-FR': { ...others['fr-FR'], 'x.k': 'Vérifiez la base dans Statut des services.' }, 'ar-SA': others['ar-SA'] }
    expect(namedPageProblems({ ...en, 'x.k': 'Check the database on Service status.' }, planted, LABELS, ORPHANS)).toEqual([
      'fr-FR x.k: does not name "État des services"',
    ])
    expect(namedPageProblems(en, others, LABELS, []).length).toBeGreaterThan(0)
  })
})
