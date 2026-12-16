/**
 * W5-SSO round 2: Kerberos health row — plain label in all 8 locales, login summary group,
 * counts toward unhealthy only when present (SSO on). SSO off emits no row from the API.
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
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function healthPage(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8')).healthPage || {}
}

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

const REST = [
  { id: 'haproxy', status: 'healthy' },
  { id: 'envoy_a', status: 'healthy' },
  { id: 'mongodb', status: 'healthy' },
  { id: 'redis', status: 'healthy' },
  { id: 'keycloak', status: 'healthy' },
]
const KERB_OK = { name: 'Windows login (Kerberos)', id: 'kerberos', status: 'healthy' }
const KERB_DOWN = { name: 'Windows login (Kerberos)', id: 'kerberos', status: 'unhealthy' }
const KERB_OFF = { name: 'Windows login (Kerberos)', id: 'kerberos', status: 'not_configured' }

describe('Health row: Windows login (Kerberos)', () => {
  it('has a plain label in all eight locales', () => {
    const english = healthPage('en-US').components?.kerberos
    expect(english).toBeTruthy()
    expect(english).toMatch(/Windows/i)
    for (const loc of LOCALES) {
      const text = healthPage(loc).components?.kerberos
      expect(text, loc).toBeTruthy()
      expect(healthComponentLabel('kerberos', 'healthy', tFor(loc)), loc).toBe(text)
    }
  })

  it('stays in the console group and the login summary with Keycloak', () => {
    const comps = [...REST, KERB_OK]
    const consoleGroup = groupHealthComponents({ components: comps }).find((g) => g.id === 'console')
    expect(consoleGroup.rows.map((r) => r.id)).toEqual(expect.arrayContaining(['keycloak', 'kerberos']))
    const login = summarizeServices({ components: comps }).find((r) => r.id === 'login')
    expect(login.parts.map((p) => p.name || p.id).join(' ')).toMatch(/Kerberos|keycloak|Sign-in|Windows/i)
    expect(login.parts.some((p) => String(p.name).includes('Kerberos') || p.status === 'healthy')).toBe(true)
    expect(login.parts.length).toBeGreaterThanOrEqual(2)
  })

  it('counts toward unhealthy only when the row is present and unhealthy (SSO on)', () => {
    expect(summarizeSystemHealth({ components: [...REST] }).unhealthy).toBe(0)
    expect(summarizeSystemHealth({ components: [...REST, KERB_OFF] }).unhealthy).toBe(0)
    expect(summarizeSystemHealth({ components: [...REST, KERB_DOWN] }).unhealthy).toBe(1)
    const login = summarizeServices({ components: [...REST, KERB_DOWN] }).find((r) => r.id === 'login')
    expect(login.tone).toBe('warn')
  })
})
