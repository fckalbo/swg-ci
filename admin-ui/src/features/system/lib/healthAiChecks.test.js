/**
 * W6F AI-WEIGHTS R3: the AI service (Triton row, id triton) can answer "ready" while its checks fail.
 * The sidecar sends (sidecar/app/metrics_api.py, _ai_checks_row_state):
 *   unhealthy detail ai_checks_failing       most AI checks failed over the last 5 minutes
 *   unknown   detail ai_checks_not_measured  Prometheus did not answer, so the share is not known
 * The Health page says both in plain words (never the raw code). English, French and Arabic by hand;
 * the other locales show English until reviewed.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { healthRowNote } from './healthComponentLabel.js'

const here = dirname(fileURLToPath(import.meta.url))
const localesDir = join(here, '../../../i18n/locales')
const pageSrc = readFileSync(join(here, '../health/HealthPage.jsx'), 'utf8')
const HAND = ['en-US', 'fr-FR', 'ar-SA']
const KEYS = ['aiChecksFailing', 'aiChecksNotMeasured']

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

const failing = { id: 'triton', status: 'unhealthy', detail: 'ai_checks_failing' }
const notMeasured = { id: 'triton', status: 'unknown', detail: 'ai_checks_not_measured' }

describe('Health: AI checks failing / not measured (W6F AI-WEIGHTS R3)', () => {
  it.each(HAND)('%s has its own text for both states', (loc) => {
    const page = healthPage(loc)
    for (const key of KEYS) {
      expect(typeof page[key], `${loc} healthPage.${key}`).toBe('string')
      expect(page[key].trim().length).toBeGreaterThan(20)
    }
    if (loc !== 'en-US') {
      for (const key of KEYS) expect(page[key], `${loc} ${key} is still English`).not.toBe(healthPage('en-US')[key])
    }
  })

  it.each(HAND)('%s: the red AI row says most checks fail, in words', (loc) => {
    const t = tFor(loc)
    const note = healthRowNote(failing, t)
    expect(note).toBe(t('healthPage.aiChecksFailing'))
    expect(note).not.toContain('ai_checks_failing')
  })

  it.each(HAND)('%s: the unknown AI row says the checks were not measured, in words', (loc) => {
    const t = tFor(loc)
    const note = healthRowNote(notMeasured, t)
    expect(note).toBe(t('healthPage.aiChecksNotMeasured'))
    expect(note).not.toContain('ai_checks_not_measured')
  })

  it('English names what people see and where to look', () => {
    const t = tFor('en-US')
    expect(healthRowNote(failing, t)).toMatch(/blocked/i)
    expect(healthRowNote(notMeasured, t)).toMatch(/Prometheus|monitoring/i)
  })

  it('other rows keep their notes', () => {
    const t = tFor('en-US')
    expect(healthRowNote({ id: 'triton', status: 'healthy' }, t)).toBeNull()
    expect(healthRowNote({ id: 'redis', status: 'unknown', detail: 'x' }, t)).toBe(t('healthPage.unknownReason', { reason: 'x' }))
  })

  it('the Health page shows the row note under the state chip', () => {
    expect(pageSrc).toContain('healthRowNote(row, t)')
  })
})
