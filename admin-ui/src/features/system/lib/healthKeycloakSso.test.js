/**
 * W2-PF2: the Keycloak row of the Health page follows the single sign-on switch.
 * Off (no Keycloak container, by design): the row says single sign-on is off and nothing counts it
 * as failed. On and not answering yet: "Starting". On and down: a Problem, as before.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { healthComponentLabel } from './healthComponentLabel.js'
import { groupHealthComponents } from './healthPlainGroups.js'
import { summarizeServices, summarizeSystemHealth } from './healthSummary.js'

const here = dirname(fileURLToPath(import.meta.url))
const localesDir = join(here, '../../../i18n/locales')
const pageSrc = readFileSync(join(here, '../health/HealthPage.jsx'), 'utf8')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function healthPage(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8')).healthPage || {}
}

/** i18next's t() for one locale, English for a key the locale does not carry (as the app does). */
function tFor(loc) {
  const en = { healthPage: healthPage('en-US') }
  const own = { healthPage: healthPage(loc) }
  const find = (root, key) => key.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), root)
  return (key, opts) => {
    const hit = find(own, key) ?? find(en, key)
    if (typeof hit !== 'string') return typeof opts === 'string' ? opts : key
    return hit.replace(/\{\{(\w+)\}\}/g, (_m, name) => String(opts?.[name] ?? ''))
  }
}

/** What GET /api/dashboard/system-health answers for the Keycloak row in each state. */
const OFF = { name: 'Keycloak', id: 'keycloak', status: 'not_configured', detail: 'single sign-on is off' }
const STARTING = { name: 'Keycloak', id: 'keycloak', status: 'starting' }
const DOWN = { name: 'Keycloak', id: 'keycloak', status: 'unhealthy' }
const UP = { name: 'Keycloak', id: 'keycloak', status: 'healthy' }
const REST = [
  { id: 'haproxy', status: 'healthy' },
  { id: 'envoy_a', status: 'healthy' },
  { id: 'mongodb', status: 'healthy' },
  { id: 'redis', status: 'healthy' },
]

describe('Health row: single sign-on off', () => {
  it('says single sign-on is off, in plain words', () => {
    const label = healthComponentLabel('keycloak', 'not_configured', tFor('en-US'))
    expect(label).toMatch(/single sign-on/i)
    expect(label).toMatch(/\boff\b/i)
    expect(label).toMatch(/not in use/i)
  })

  it('has that text in all eight locales, without a setting name', () => {
    const english = healthPage('en-US').components?.keycloakOff
    expect(english).toBeTruthy()
    for (const loc of LOCALES) {
      const text = healthPage(loc).components?.keycloakOff
      expect(text, loc).toBeTruthy()
      expect(text, loc).not.toMatch(/SWG_|_ENABLED|=\s*[01]/)
      if (loc !== 'en-US') expect(text, loc).not.toBe(english)
      expect(healthComponentLabel('keycloak', 'not_configured', tFor(loc)), loc).toBe(text)
    }
  })

  it('is not counted as a failed component', () => {
    const s = summarizeSystemHealth({ components: [...REST, OFF] })
    expect(s.unhealthy).toBe(0)
    expect(s.tone).toBe('ok')
    const login = summarizeServices({ components: [...REST, OFF] }).find((r) => r.id === 'login')
    expect(login.state).toBe('Off')
    expect(login.tone).toBe('off')
  })

  it('stays in the console group of the Health page', () => {
    const consoleGroup = groupHealthComponents({ components: [...REST, OFF] }).find((g) => g.id === 'console')
    expect(consoleGroup.rows.map((r) => r.id)).toContain('keycloak')
  })
})

describe('Health row: single sign-on on', () => {
  it('keeps the sign-in label when Keycloak is up, starting or down', () => {
    const t = tFor('en-US')
    const on = healthPage('en-US').components.keycloak
    for (const row of [UP, STARTING, DOWN]) {
      expect(healthComponentLabel('keycloak', row.status, t), row.status).toBe(on)
    }
  })

  it('has a "starting" state text in all eight locales', () => {
    for (const loc of LOCALES) {
      const text = healthPage(loc).status?.starting
      expect(text, loc).toBeTruthy()
      expect(text, loc).not.toBe(healthPage(loc).status.unhealthy)
      expect(text, loc).not.toBe(healthPage(loc).status.healthy)
    }
    // The page renders the state through healthPage.status.<status>.
    expect(pageSrc).toMatch(/healthPage\.status\.\$\{row\.status \|\| 'unknown'\}/)
  })

  it('starting is neither failed nor working', () => {
    const s = summarizeSystemHealth({ components: [...REST, STARTING] })
    expect(s.unhealthy).toBe(0)
    const login = summarizeServices({ components: [...REST, STARTING] }).find((r) => r.id === 'login')
    expect(login.state).toBe('Starting')
    expect(login.tone).toBe('idle')
  })

  it('really down is still a problem', () => {
    const s = summarizeSystemHealth({ components: [...REST, DOWN] })
    expect(s.unhealthy).toBe(1)
    expect(s.tone).toBe('warn')
    const login = summarizeServices({ components: [...REST, DOWN] }).find((r) => r.id === 'login')
    expect(login.state).toBe('Down')
    expect(login.tone).toBe('bad')
  })

  it('up is working', () => {
    const login = summarizeServices({ components: [...REST, UP] }).find((r) => r.id === 'login')
    expect(login.state).toBe('Working')
  })
})
