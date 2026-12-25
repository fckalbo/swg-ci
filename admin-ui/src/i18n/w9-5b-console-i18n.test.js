import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import en from './locales/en-US/system.json'
import fr from './locales/fr-FR/system.json'
import ar from './locales/ar-SA/system.json'

/**
 * W9-5b console (plan item 6): the three new blocks (mailSettings.chatChange, mailSettings.pdTest,
 * mailSettings.pdPages) exist in en-US, fr-FR and ar-SA; the Arabic is Arabic; labels use plain
 * words; every answer code the merged backend can give has a phrase (read from the sidecar files, so
 * a new code without a phrase fails here); the failed-pages sentence has the plural forms of each
 * language (Intl.PluralRules, as i18next picks them) and never says "Last page failed".
 */

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..')
const read = (rel) => readFileSync(join(ROOT, rel), 'utf8')

function flat(obj, prefix = '') {
  /** @type {Record<string, unknown>} */
  const out = {}
  if (!obj || typeof obj !== 'object') return out
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = v
  }
  return out
}

const FILES = { 'en-US': en, 'fr-FR': fr, 'ar-SA': ar }
const FLAT = Object.fromEntries(Object.entries(FILES).map(([l, f]) => [l, flat(f.mailSettings, 'mailSettings')]))
const BLOCKS = ['mailSettings.chatChange.', 'mailSettings.pdTest.', 'mailSettings.pdPages.']
const PLURAL = 'mailSettings.pdPages.failed'
const SUFFIX = /_(zero|one|two|few|many|other)$/
const ARABIC = /[؀-ۿ]/
const placeholders = (s) => (String(s).match(/\{\{[^}]+\}\}/g) || []).sort()
const keysOf = (lang, p) => Object.keys(FLAT[lang]).filter((k) => k.startsWith(p)).sort()
const allNew = (lang) => BLOCKS.flatMap((p) => keysOf(lang, p))
/** The plain key without its plural suffix. */
const stem = (k) => (k.startsWith(`${PLURAL}_`) ? PLURAL : k)

/** Reasons a test page can come back with (merged backend: pagerduty_page.py and the pin). */
function backendTestReasons() {
  const src = read('sidecar/app/mail_engine/pagerduty_page.py')
  const pin = read('sidecar/app/mail_engine/egress_pin.py')
  const codes = new Set([...src.matchAll(/"reason": "([a-z_]+)"/g)].map((m) => m[1]))
  for (const m of src.matchAll(/\d{3}: "([a-z_]+)"/g)) codes.add(m[1])
  for (const m of src.matchAll(/"([a-z_]+)" if timed_out else "([a-z_]+)"/g)) codes.add(m[1]).add(m[2])
  for (const m of (src.match(/\.get\(answer\.status_code, "([a-z_]+)"\)/) || []).slice(1)) codes.add(m)
  const phrases = pin.match(/PHRASES = \{([\s\S]*?)\n\}/)
  for (const m of (phrases?.[1] || '').matchAll(/"([a-z_]+)":/g)) codes.add(m[1])
  return [...codes].sort()
}

/** 409 states before anything is sent (engine NOT_READY; the sidecar answers two of them first). */
function backendTestRefusals() {
  const src = read('sidecar/app/mail_engine/pagerduty_page.py')
  const block = src.match(/NOT_READY = \{([\s\S]*?)\n\}/)
  return [...(block?.[1] || '').matchAll(/^\s+"([a-z_]+)":/gm)].map((m) => m[1]).sort()
}

describe('W9-5b console strings: en-US, fr-FR, ar-SA', () => {
  it('reads the backend lists (the guard is not empty)', () => {
    const reasons = backendTestReasons()
    for (const c of ['invalid_key', 'rate_limited', 'tls_failed', 'timeout', 'unreachable', 'unexpected_answer', 'address_refused']) {
      expect(reasons, c).toContain(c)
    }
    expect(backendTestRefusals()).toEqual(['key_unreadable', 'not_available', 'not_configured', 'region_not_valid'])
    const routes = read('sidecar/app/mail/routes.py')
    expect(routes).toMatch(/@router\.post\("\/pagerduty\/test"\)/)
    expect(routes).toMatch(/@router\.put\("\/chat\/\{index\}"\)/)
  })

  it('every test-page reason and every 409 state has a phrase', () => {
    const missing = [
      ...backendTestReasons().filter((c) => typeof FLAT['en-US'][`mailSettings.pdTest.reason.${c}`] !== 'string'),
      ...backendTestRefusals().filter((c) => typeof FLAT['en-US'][`mailSettings.pdTest.refused.${c}`] !== 'string').map((c) => `refused.${c}`),
    ]
    expect(missing).toEqual([])
  })

  it('tls_failed carries the ruled sentence (ruling W9-5B TLS)', () => {
    const phrase = read('sidecar/app/mail_engine/pagerduty_page.py').match(/TLS_PHRASE = "([^"]+)"/)?.[1]
    expect(phrase).toBe("The receiver's certificate could not be checked or was refused")
    expect(FLAT['en-US']['mailSettings.pdTest.reason.tls_failed']).toContain(phrase)
  })

  it('the failed-pages reasons Alertmanager labels have a plain phrase', () => {
    expect(read('sidecar/app/mail/pagerduty.py')).toContain('reason = m.group(1) if m else "unknown"')
    for (const r of ['clientError', 'serverError', 'other', 'unknown']) {
      expect(typeof FLAT['en-US'][`mailSettings.pdPages.reason.${r}`], r).toBe('string')
    }
  })

  it('the blocks exist and have the same keys in the three languages (the plural forms aside)', () => {
    for (const p of BLOCKS) {
      const plain = (lang) => [...new Set(keysOf(lang, p).map(stem))].sort()
      expect(plain('en-US').length, p).toBeGreaterThan(3)
      expect(plain('fr-FR'), `fr-FR ${p}`).toEqual(plain('en-US'))
      expect(plain('ar-SA'), `ar-SA ${p}`).toEqual(plain('en-US'))
    }
  })

  it('the failed-pages sentence has a base form and exactly the plural forms of each language', () => {
    for (const lang of Object.keys(FILES)) {
      const forms = keysOf(lang, `${PLURAL}_`).map((k) => k.match(SUFFIX)?.[1]).sort()
      expect(forms, lang).toEqual([...new Intl.PluralRules(lang).resolvedOptions().pluralCategories].sort())
      expect(typeof FLAT[lang][PLURAL], `${lang} base`).toBe('string')
    }
  })

  it('every value is a non-empty string with the English placeholders', () => {
    const bad = []
    for (const lang of Object.keys(FILES)) {
      for (const k of allNew(lang)) {
        const v = FLAT[lang][k]
        if (typeof v !== 'string' || !v.trim()) bad.push(`${lang} ${k} empty`)
        const source = FLAT['en-US'][k] ?? FLAT['en-US'][`${PLURAL}_other`]
        // Arabic zero / one / two name the number in words ("صفحة واحدة", "صفحتين"): no {{count}}.
        const wordsOnly = lang === 'ar-SA' && /^mailSettings\.pdPages\.failed_(zero|one|two)$/.test(k)
        const want = wordsOnly ? [] : placeholders(source)
        if (JSON.stringify(placeholders(v)) !== JSON.stringify(want)) bad.push(`${lang} ${k} placeholders`)
      }
    }
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('the Arabic is Arabic and the French is French: never a copy', () => {
    // RULING (CTO) W9-5B CONSOLE ARABIC #4: pdPages.reasonCount is "{{reason}}: {{count}}", exactly as
    // en. Only that key, and only while its value is placeholders and punctuation, skips the two ar checks.
    const PLACEHOLDERS_ONLY = /^(?:\{\{[a-z]+\}\}|[\s:])+$/
    const exempt = (k, v) => k === 'mailSettings.pdPages.reasonCount' && PLACEHOLDERS_ONLY.test(String(v))
    const bad = []
    for (const k of allNew('ar-SA')) {
      const v = FLAT['ar-SA'][k]
      if (exempt(k, v)) continue
      if (!ARABIC.test(String(v))) bad.push(`${k}: no Arabic letter`)
      if (v === FLAT['fr-FR'][k] || v === FLAT['en-US'][k]) bad.push(`${k}: copied`)
    }
    for (const k of allNew('fr-FR')) if (FLAT['fr-FR'][k] === FLAT['en-US'][k]) bad.push(`fr ${k}: copied`)
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('labels use plain words (internal terms only in keys ending in Help) and carry no link', () => {
    const JARGON = /Apprise|Alertmanager|routing_key|HMAC|egress|sidecar|mail engine|include_names|dedup|UPN\b|\bAPI\b|restart-stack|container|clientError|serverError|Events API|\bHTTP\b|\bTLS\b/i
    const bad = []
    for (const lang of Object.keys(FILES)) {
      for (const k of allNew(lang)) {
        const v = String(FLAT[lang][k])
        if (!/Help$/.test(k) && JARGON.test(v)) bad.push(`${lang} ${k}: ${v.match(JARGON)[0]}`)
        if (v.includes('://')) bad.push(`${lang} ${k}: link`)
      }
    }
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('never "Last page failed" (CTO Q-COPY), in any language', () => {
    const LAST = /last page failed|dernière page (a )?échou|فشلت (ال)?صفحة الأخيرة|آخر صفحة فشلت/i
    for (const lang of Object.keys(FILES)) {
      for (const k of allNew(lang)) expect(String(FLAT[lang][k]), `${lang} ${k}`).not.toMatch(LAST)
    }
  })

  it('the test-page sentence says what it proves and what it does not', () => {
    const v = FLAT['en-US']['mailSettings.pdTest.proves']
    expect(v).toMatch(/proves the key and the region/)
    expect(v).toMatch(/not that the alert service has loaded/)
  })
})
