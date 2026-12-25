import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import en from './locales/en-US/system.json'
import fr from './locales/fr-FR/system.json'
import ar from './locales/ar-SA/system.json'

/**
 * W9-6 part B: every string of the "Use my monitoring" panel, its Health labels, the Logs words and
 * the "Grafana is off by your choice" page sits in its own block (system.json `ownMonitoring`) in
 * en-US, fr-FR and ar-SA. The Arabic is an Arabic draft (marked for the CTO's review), never a French
 * or English copy. Every state the merged backend can answer has a phrase: the lists are read from
 * sidecar/app/own_monitoring.py and sidecar/app/modules/effective.py, so a new view state, reason or
 * stopped service without a console phrase fails here.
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

const EN = flat(en.ownMonitoring, 'ownMonitoring')
const FR = flat(fr.ownMonitoring, 'ownMonitoring')
const AR = flat(ar.ownMonitoring, 'ownMonitoring')
const ARABIC = /[؀-ۿ]/
const placeholders = (s) => (String(s).match(/\{\{[^}]+\}\}/g) || []).sort()

/** view_state() return values (own_monitoring.py). */
function backendViews() {
  const src = read('sidecar/app/own_monitoring.py')
  const body = src.match(/def view_state\([\s\S]*?\n\n\n/)?.[0] || ''
  const returns = body.split('\n').filter((line) => /^\s+return\b/.test(line))
  return [...new Set(returns.flatMap((line) => [...line.matchAll(/"([a-z_]+)"/g)].map((m) => m[1])))].sort()
}

/** The obs_full reasons and state the overlay sets (modules/effective.py _own_monitoring_overlay). */
function backendOverlay() {
  const src = read('sidecar/app/modules/effective.py')
  const body = src.match(/async def _own_monitoring_overlay\([\s\S]*?\n\n\n/)?.[0] || ''
  const reasons = [...body.matchAll(/meta\["reason"\] = "([a-z_]+)"/g)].map((m) => m[1])
  const states = [...body.matchAll(/meta\["state"\] = "([a-z_]+)"/g)].map((m) => m[1])
  return { reasons: [...new Set(reasons)].sort(), states: [...new Set(states)].sort() }
}

/** STOPS (own_monitoring.py): the services GET /admin/monitoring/own can list. */
function backendStops() {
  const src = read('sidecar/app/own_monitoring.py')
  const tuple = src.match(/^STOPS = \(([^)]*)\)/m)?.[1] || ''
  return [...tuple.matchAll(/"([a-z_-]+)"/g)].map((m) => m[1]).sort()
}

describe('W9-6 console strings: en-US, fr-FR, ar-SA', () => {
  it('reads the backend lists (the guard is not empty)', () => {
    expect(backendViews()).toEqual(['down', 'not_answering', 'not_verified', 'off_by_choice', 'running'])
    expect(backendOverlay()).toEqual({
      reasons: ['own_monitoring', 'own_monitoring_not_answering', 'own_monitoring_not_applied', 'own_monitoring_not_verified'],
      states: ['off_by_choice'],
    })
    expect(backendStops()).toEqual(['cadvisor', 'grafana_ha', 'loki', 'loki-init', 'otel-collector', 'promtail', 'tempo'])
    expect(Object.keys(EN).length).toBeGreaterThan(40)
  })

  it('every view state the backend answers has a label', () => {
    for (const v of backendViews()) {
      for (const [lang, set] of [['en', EN], ['fr', FR], ['ar', AR]]) {
        expect(typeof set[`ownMonitoring.view.${v}`], `${lang} view.${v}`).toBe('string')
      }
    }
  })

  it('every obs_full reason has a console summary', () => {
    const KIND = {
      own_monitoring: 'off_by_choice',
      own_monitoring_not_applied: 'not_applied',
      own_monitoring_not_answering: 'not_answering',
      own_monitoring_not_verified: 'not_verified',
    }
    for (const r of backendOverlay().reasons) {
      expect(KIND[r], `reason ${r} has a console kind`).toBeTruthy()
      for (const [lang, set] of [['en', EN], ['fr', FR], ['ar', AR]]) {
        expect(typeof set[`ownMonitoring.console.${KIND[r]}`], `${lang} console.${KIND[r]}`).toBe('string')
      }
    }
  })

  it('every service the switch can stop has a plain name', () => {
    for (const s of backendStops()) {
      for (const [lang, set] of [['en', EN], ['fr', FR], ['ar', AR]]) {
        expect(typeof set[`ownMonitoring.service.${s}`], `${lang} service.${s}`).toBe('string')
      }
    }
  })

  it('the CTO ruling Q-APPLIED copy is there, word for word in en-US', () => {
    expect(EN['ownMonitoring.notAnswering']).toBe('Not applied yet: {{service}} is not answering')
    expect(FR['ownMonitoring.notAnswering']).toContain('{{service}}')
    expect(AR['ownMonitoring.notAnswering']).toContain('{{service}}')
  })

  it('"Prometheus and alerts stay on" and "nothing to switch off on this edition" are said', () => {
    expect(EN['ownMonitoring.keepsOn']).toBe('Prometheus and alerts stay on.')
    expect(EN['ownMonitoring.state.nothing_here']).toMatch(/^Nothing to switch off on this edition/)
  })

  it('the same keys in the three locales, none empty', () => {
    const keys = Object.keys(EN).sort()
    expect(Object.keys(FR).sort()).toEqual(keys)
    expect(Object.keys(AR).sort()).toEqual(keys)
    for (const k of keys) {
      for (const [lang, set] of [['en', EN], ['fr', FR], ['ar', AR]]) {
        expect(typeof set[k] === 'string' && set[k].trim().length > 0, `${lang} ${k}`).toBe(true)
      }
    }
  })

  it('French and Arabic are translations, with the same placeholders', () => {
    for (const k of Object.keys(EN)) {
      expect(FR[k], `fr ${k} copies en`).not.toBe(EN[k])
      expect(AR[k], `ar ${k} copies en`).not.toBe(EN[k])
      expect(AR[k], `ar ${k} copies fr`).not.toBe(FR[k])
      expect(String(AR[k]), `ar ${k} is Arabic script`).toMatch(ARABIC)
      expect(placeholders(FR[k]), `fr ${k} placeholders`).toEqual(placeholders(EN[k]))
      expect(placeholders(AR[k]), `ar ${k} placeholders`).toEqual(placeholders(EN[k]))
    }
  })

  it('the block is its own: no ownMonitoring key inside the Health self-test strings', () => {
    for (const file of [en, fr, ar]) {
      const hp = flat(file.healthPage, 'healthPage')
      expect(Object.keys(hp).filter((k) => /ownMonitoring|own_monitoring|offByChoice/.test(k))).toEqual([])
    }
  })
})

describe('W9-6 part B: the ar-SA values ruled by the CTO (CTO RULING W9-6 PART B ARABIC, 25 Dec)', () => {
  const EDITION_KEYS = [
    'state.nothing_here', 'meaning.nothing_here', 'todo.nothing_here', 'stopsEmpty', 'askOnNothing', 'askOffNothing',
  ]

  it('"edition" is «الإصدار» (common.edition.nameLabel), never «الطبعة», anywhere in the block', () => {
    expect(Object.entries(AR).filter(([, v]) => String(v).includes('الطبعة')).map(([k]) => k)).toEqual([])
    for (const k of EDITION_KEYS) expect(String(AR[`ownMonitoring.${k}`]), k).toContain('الإصدار')
    expect(AR['ownMonitoring.state.nothing_here']).toBe('لا شيء لإيقافه في هذا الإصدار')
    expect(AR['ownMonitoring.stopsEmpty']).toBe('لا شيء لإيقافه في هذا الإصدار.')
  })

  it('view.down is «متعطّل», the shipped health.svcState.Down', () => {
    expect(AR['ownMonitoring.view.down']).toBe('متعطّل')
    expect(AR['ownMonitoring.view.down']).toBe(ar.health?.svcState?.Down)
  })
})
