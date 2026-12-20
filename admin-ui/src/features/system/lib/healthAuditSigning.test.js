/**
 * W6-R item 1 (founder ruling 2026-12-20, ledger L3141): the "Admin trail signing" Health row.
 * The sidecar sends it red (unhealthy) with reason missing | too_short when the box has no usable
 * signing key. The Health page shows it in the console group, labelled, with the case in plain words.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { healthComponentLabel, healthRowNote } from './healthComponentLabel.js'
import { groupHealthComponents } from './healthPlainGroups.js'
import { summarizeServices, summarizeSystemHealth } from './healthSummary.js'

const here = dirname(fileURLToPath(import.meta.url))
const localesDir = join(here, '../../../i18n/locales')
const pageSrc = readFileSync(join(here, '../health/HealthPage.jsx'), 'utf8')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function healthPage(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8')).healthPage || {}
}

function tFor(loc) {
  const own = { healthPage: healthPage(loc) }
  const find = (root, key) => key.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), root)
  return (key, opts) => {
    const hit = find(own, key)
    if (typeof hit !== 'string') return typeof opts === 'string' ? opts : key
    return hit.replace(/\{\{(\w+)\}\}/g, (_m, name) => String(opts?.[name] ?? ''))
  }
}

const MISSING = { name: 'Admin trail signing', id: 'audit_signing', status: 'unhealthy', reason: 'missing', detail: 'x' }
const TOO_SHORT = { ...MISSING, reason: 'too_short' }
const SIGNED = { name: 'Admin trail signing', id: 'audit_signing', status: 'healthy', detail: 'signed' }

describe('Health row: Admin trail signing', () => {
  it('sits in the console group, so the Health page lists it', () => {
    const groups = groupHealthComponents({ components: [{ id: 'mongodb', status: 'healthy' }, MISSING] })
    expect(groups.find((g) => g.id === 'console').rows.map((r) => r.id)).toEqual(['mongodb', 'audit_signing'])
  })

  it('has a plain label in all eight locales', () => {
    expect(healthPage('en-US').components?.audit_signing).toBe('Admin trail signing')
    for (const loc of LOCALES) {
      const text = healthPage(loc).components?.audit_signing
      expect(text, loc).toBeTruthy()
      expect(healthComponentLabel('audit_signing', 'unhealthy', tFor(loc)), loc).toBe(text)
    }
  })

  it('says which case it is, in plain words, in all eight locales', () => {
    for (const loc of LOCALES) {
      const t = tFor(loc)
      const missing = healthRowNote(MISSING, t)
      const short = healthRowNote(TOO_SHORT, t)
      expect(missing, loc).toBe(healthPage(loc).auditSigningMissing)
      expect(short, loc).toBe(healthPage(loc).auditSigningTooShort)
      expect(missing, loc).toBeTruthy()
      expect(short, loc).toBeTruthy()
      expect(short, loc).not.toBe(missing)
      expect(short, loc).toContain('32')
    }
    const en = tFor('en-US')
    expect(healthRowNote(MISSING, en).toLowerCase()).toMatch(/no signing key/)
    expect(healthRowNote(MISSING, en).toLowerCase()).toMatch(/not signed/)
    expect(healthRowNote(TOO_SHORT, en).toLowerCase()).toMatch(/shorter than 32 characters/)
    expect(healthRowNote(TOO_SHORT, en).toLowerCase()).toMatch(/not signed/)
    for (const loc of ['fr-FR', 'ar-SA']) {
      expect(healthPage(loc).auditSigningMissing).not.toBe(healthPage('en-US').auditSigningMissing)
      expect(healthPage(loc).auditSigningTooShort).not.toBe(healthPage('en-US').auditSigningTooShort)
    }
  })

  it('adds nothing under a green row; other rows keep their unknown reason', () => {
    const en = tFor('en-US')
    expect(healthRowNote(SIGNED, en)).toBeNull()
    expect(healthRowNote({ id: 'redis', status: 'healthy', detail: 'x' }, en)).toBeNull()
    expect(healthRowNote({ id: 'clamav', status: 'unknown', detail: 'probe timeout' }, en)).toBe(
      en('healthPage.unknownReason', { reason: 'probe timeout' }),
    )
    // A reason this page does not know yet: show what the sidecar said rather than guess.
    expect(healthRowNote({ ...MISSING, reason: 'later', detail: 'Plain words.' }, en)).toBe('Plain words.')
  })

  it('the group table renders the note under the state chip', () => {
    expect(pageSrc).toMatch(/healthRowNote\(row, t\)/)
  })

  it('counts as a problem in the plain summaries (no new summary code)', () => {
    const comps = [{ id: 'haproxy', status: 'healthy' }, MISSING]
    expect(summarizeSystemHealth({ components: comps }).tone).not.toBe('ok')
    const other = summarizeServices({ components: comps }).find((r) => r.parts.some((p) => p.status === 'unhealthy'))
    expect(other.tone).toBe('bad')
  })
})
