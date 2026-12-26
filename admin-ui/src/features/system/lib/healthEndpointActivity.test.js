/**
 * W7 rule 7 (RULING (CTO) W7 RULE 7 EXTRA FILES, step 3): the "Endpoint activity" row on Service status.
 * The sidecar sends it (metrics_api _endpoint_activity_health_row, group sensor) with a state
 * ok | off | warn | fail and a reason. The page lists it in the extras group, labelled, with the reason in
 * the console's own words, never the server's English detail.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { healthComponentLabel, healthRowNote } from './healthComponentLabel.js'
import { groupHealthComponents } from './healthPlainGroups.js'

const here = dirname(fileURLToPath(import.meta.url))
const localesDir = join(here, '../../../i18n/locales')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA']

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

// reason -> [state, status, locale key] (sidecar/app/endpoint_activity/signals.py REASONS and _STATUS)
const REASONS = {
  ok: ['ok', 'healthy', 'ok'],
  off_install: ['off', 'not_configured', 'offInstall'],
  off_box: ['off', 'not_configured', 'offBox'],
  wipe_pending: ['warn', 'unhealthy', 'wipePending'],
  trail_lost: ['warn', 'unhealthy', 'trailLost'],
  retention_failing: ['warn', 'unhealthy', 'retentionFailing'],
  wipe_overdue: ['fail', 'unhealthy', 'wipeOverdue'],
}

function row(reason) {
  const [state, status] = REASONS[reason]
  return { id: 'endpoint_activity', name: 'Endpoint activity', group: 'sensor', status, state, reason,
    detail: 'English detail from the server' }
}

describe('Service status row: Endpoint activity', () => {
  it.each(Object.keys(REASONS))('lists the %s row in the extras group, and only there', (reason) => {
    const groups = groupHealthComponents({ components: [{ id: 'redis', status: 'healthy' }, row(reason)] })
    expect(groups.find((g) => g.id === 'extras').rows.map((r) => r.id)).toEqual(['endpoint_activity'])
    for (const g of groups.filter((x) => x.id !== 'extras')) {
      expect(g.rows.map((r) => r.id)).not.toContain('endpoint_activity')
    }
  })

  it.each(Object.keys(REASONS))('says %s in plain English words, never the server detail', (reason) => {
    const t = tFor('en-US')
    const note = healthRowNote(row(reason), t)
    expect(note).toBe(healthPage('en-US').endpointActivity[REASONS[reason][2]])
    expect(note).not.toBe('English detail from the server')
    expect(healthComponentLabel('endpoint_activity', row(reason).status, t)).toBe('Endpoint activity')
  })

  it('covers every state: ok, off, warn and fail each have their own words', () => {
    const t = tFor('en-US')
    const byState = {}
    for (const reason of Object.keys(REASONS)) {
      const [state] = REASONS[reason]
      ;(byState[state] ||= new Set()).add(healthRowNote(row(reason), t))
    }
    expect(Object.keys(byState).sort()).toEqual(['fail', 'off', 'ok', 'warn'])
    expect(byState.fail.has(healthPage('en-US').endpointActivity.wipeOverdue)).toBe(true)
  })

  it('has the same keys in en-US, fr-FR and ar-SA, each in its own language', () => {
    const en = healthPage('en-US').endpointActivity
    const keys = (o, p = '') =>
      Object.entries(o).flatMap(([k, v]) => (typeof v === 'string' ? [p + k] : keys(v, `${p}${k}.`))).sort()
    for (const loc of LOCALES) {
      const own = healthPage(loc)
      expect(keys(own.endpointActivity), loc).toEqual(keys(en))
      expect(own.components.endpoint_activity, loc).toBeTruthy()
      for (const reason of Object.keys(REASONS)) {
        expect(healthRowNote(row(reason), tFor(loc)), `${loc} ${reason}`).toBe(own.endpointActivity[REASONS[reason][2]])
      }
    }
    expect(healthPage('ar-SA').endpointActivity.wipeOverdue).toMatch(/[؀-ۿ]/)
    expect(healthPage('fr-FR').endpointActivity.wipeOverdue).not.toBe(en.wipeOverdue)
  })

  it('an unknown row (the builder timed out) still says why, never nothing', () => {
    const unknown = { id: 'endpoint_activity', status: 'unknown', detail: 'TimeoutError' }
    expect(healthRowNote(unknown, tFor('en-US'))).toContain('TimeoutError')
  })
})
