/**
 * W6F LABA-05 (P1): Lab A S38 cut the appliance's internet line; Health still said "all healthy".
 * The sidecar now sends an "Internet / upstream" row (id internet) from its own check:
 *   healthy  detail reachable
 *   unhealthy detail unreachable | dns_not_answering, with since (ISO time)
 *   unknown  detail not_checked_yet | check_stale (with checked_at) | check_not_set_up
 * The Health page lists it with the filtering path, says in plain words what is wrong and since when,
 * and shows a warning at the top while it is down. English, French and Arabic by hand; the other
 * locales show English until reviewed (localeCoverage marks them partial).
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { healthComponentLabel, healthRowNote, internetDownNotice } from './healthComponentLabel.js'
import { groupHealthComponents } from './healthPlainGroups.js'

const here = dirname(fileURLToPath(import.meta.url))
const localesDir = join(here, '../../../i18n/locales')
const pageSrc = readFileSync(join(here, '../health/HealthPage.jsx'), 'utf8')
const HAND = ['en-US', 'fr-FR', 'ar-SA']
const KEYS = [
  'internetReachable',
  'internetUnreachable',
  'internetDnsDown',
  'internetNotCheckedYet',
  'internetCheckStale',
  'internetCheckNotSetUp',
  'internetDownTitle',
  'internetDnsDownTitle',
]

function healthPage(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8')).healthPage || {}
}

function tFor(loc) {
  const own = { healthPage: healthPage(loc) }
  const fallback = { healthPage: healthPage('en-US') }
  const find = (root, key) => key.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), root)
  return (key, opts) => {
    const hit = find(own, key) ?? find(fallback, key)
    if (typeof hit !== 'string') return typeof opts === 'string' ? opts : key
    return hit.replace(/\{\{(\w+)\}\}/g, (_m, name) => String(opts?.[name] ?? ''))
  }
}

/** Fixed clock text so the test does not depend on the machine's time zone. */
const hhmm = (iso) => String(iso).slice(11, 16)

const SINCE = '2026-12-20T14:05:09+00:00'
const UP = { id: 'internet', name: 'Internet / upstream', status: 'healthy', detail: 'reachable' }
const DOWN = { ...UP, status: 'unhealthy', detail: 'unreachable', since: SINCE }
const DNS = { ...UP, status: 'unhealthy', detail: 'dns_not_answering', since: SINCE }
const NEVER = { ...UP, status: 'unknown', detail: 'not_checked_yet' }
const STALE = { ...UP, status: 'unknown', detail: 'check_stale', checked_at: '2026-12-20T13:58:00+00:00' }
const NOT_SET_UP = { ...UP, status: 'unknown', detail: 'check_not_set_up' }

describe('Health row: Internet / upstream', () => {
  it('sits with the filtering path', () => {
    const groups = groupHealthComponents({ components: [{ id: 'proxy', status: 'healthy' }, DOWN] })
    expect(groups.find((g) => g.id === 'filtering').rows.map((r) => r.id)).toEqual(['proxy', 'internet'])
  })

  it('is labelled in plain words in English, French and Arabic', () => {
    expect(healthPage('en-US').components?.internet).toBe('Internet / upstream')
    for (const loc of HAND) {
      const text = healthPage(loc).components?.internet
      expect(text, loc).toBeTruthy()
      expect(healthComponentLabel('internet', 'unhealthy', tFor(loc)), loc).toBe(text)
    }
    expect(healthPage('fr-FR').components.internet).not.toBe(healthPage('en-US').components.internet)
    expect(healthPage('ar-SA').components.internet).toMatch(/[؀-ۿ]/)
  })

  it('says reachable / unreachable since HH:MM / DNS not answering since HH:MM', () => {
    const en = tFor('en-US')
    expect(healthRowNote(UP, en, hhmm)).toMatch(/^Reachable/)
    const down = healthRowNote(DOWN, en, hhmm)
    expect(down).toMatch(/^Unreachable since 14:05/)
    expect(down.toLowerCase()).toContain('cannot reach the internet')
    const dns = healthRowNote(DNS, en, hhmm)
    expect(dns).toMatch(/^DNS not answering since 14:05/)
    expect(dns).not.toBe(down)
  })

  it('never reads as fine without a fresh check', () => {
    const en = tFor('en-US')
    expect(healthRowNote(NEVER, en, hhmm)).toBe(healthPage('en-US').internetNotCheckedYet)
    expect(healthRowNote(STALE, en, hhmm)).toContain('13:58')
    expect(healthRowNote(STALE, en, hhmm)).not.toMatch(/^Reachable/)
    expect(healthRowNote(NOT_SET_UP, en, hhmm)).toBe(healthPage('en-US').internetCheckNotSetUp)
    // The generic "unknown reason" line is not used for this row (its detail codes are not words).
    expect(healthRowNote(NEVER, en, hhmm)).not.toContain('not_checked_yet')
  })

  it('has every note by hand in English, French and Arabic', () => {
    for (const loc of HAND) {
      const page = healthPage(loc)
      for (const key of KEYS) expect(page[key], `${loc} ${key}`).toBeTruthy()
    }
    for (const loc of ['fr-FR', 'ar-SA']) {
      for (const key of KEYS) expect(healthPage(loc)[key], `${loc} ${key}`).not.toBe(healthPage('en-US')[key])
    }
    for (const key of KEYS) expect(healthPage('ar-SA')[key], key).toMatch(/[؀-ۿ]/)
    for (const loc of HAND) {
      const t = tFor(loc)
      expect(healthRowNote(DOWN, t, hhmm), loc).toContain('14:05')
      expect(healthRowNote(DNS, t, hhmm), loc).toContain('14:05')
    }
  })

  it('gives the top-of-page warning only while it is down', () => {
    const en = tFor('en-US')
    expect(internetDownNotice({ components: [UP] }, en, hhmm)).toBeNull()
    expect(internetDownNotice({ components: [NEVER] }, en, hhmm)).toBeNull()
    expect(internetDownNotice({ components: [] }, en, hhmm)).toBeNull()
    expect(internetDownNotice(undefined, en, hhmm)).toBeNull()
    const n = internetDownNotice({ components: [DOWN] }, en, hhmm)
    expect(n.title).toBe(healthPage('en-US').internetDownTitle)
    expect(n.body).toBe(healthRowNote(DOWN, en, hhmm))
    const d = internetDownNotice({ components: [DNS] }, en, hhmm)
    expect(d.title).toBe(healthPage('en-US').internetDnsDownTitle)
    expect(pageSrc).toContain('internetDownNotice(')
  })

  it('leaves other rows as they were', () => {
    const en = tFor('en-US')
    expect(healthRowNote({ id: 'redis', status: 'healthy', detail: 'x' }, en)).toBeNull()
    expect(healthRowNote({ id: 'clamav', status: 'unknown', detail: 'probe timeout' }, en)).toBe(
      en('healthPage.unknownReason', { reason: 'probe timeout' }),
    )
  })
})
