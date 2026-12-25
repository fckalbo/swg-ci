// @vitest-environment happy-dom
import axe from 'axe-core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'
import { api } from '@/shared/lib/api.js'

/**
 * W9-6 part B, design §8: the console page "Grafana is off by your choice", opened from the sidebar
 * instead of /grafana/ (which answers 502 once Grafana is stopped). It says off by choice only when the
 * console view says so: GET /admin/edition own_monitoring_probe set (the switch is on), then
 * GET /admin/effective-config modules.obs_full.own_monitoring.views.grafana_ha === "off_by_choice".
 * Any other view (running, not answering, not checked yet, down), an unreadable view or the switch off
 * says it is not off by choice and offers Grafana.
 */

const authState = vi.hoisted(() => ({ roles: ['superadmin'] }))
const editionState = vi.hoisted(() => ({ current: null }))
const w8 = vi.hoisted(() => ({ on: false }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({ hydrated: true, user: { username: 'sara', roles: authState.roles }, roles: authState.roles, ...flags(authState.roles) }),
  }
})
vi.mock('@/app/EditionContext.jsx', () => ({ useEdition: () => editionState.current }))
vi.mock('@/app/consoleW8.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useConsoleW8: () => ({ ready: true, on: w8.on }) }
})

const { default: GrafanaOffPage } = await import('./GrafanaOffPage.jsx')

const O = en.ownMonitoring ?? {}
const PANEL = '/settings/own-monitoring'
const PROBE = { probe_age_s: 4.2, stale: false, ttl_s: 30 }
const text = (el) => (el?.textContent || '').replace(/\s+/g, ' ')

let effective = null
let calls = []
function mockApi() {
  calls = []
  vi.spyOn(api, 'get').mockImplementation((url) => {
    calls.push(url)
    if (url === '/admin/effective-config') {
      return effective instanceof Error ? Promise.reject(effective) : Promise.resolve({ data: effective })
    }
    return Promise.reject({ response: { status: 404 } })
  })
}
const views = (grafana, loki = 'off_by_choice') => ({
  layout: 'ha',
  registry_state: 'ok',
  modules: {
    obs_full: {
      state: grafana === 'off_by_choice' && loki === 'off_by_choice' ? 'off_by_choice' : 'on',
      reason: 'own_monitoring',
      own_monitoring: { views: { grafana_ha: grafana, loki }, ...PROBE },
    },
  },
})
const edition = (data) => ({ ready: true, isError: false, data, isModuleOn: (id) => data?.modules?.[id] !== false })
const SWITCH_ON_APPLIED = edition({ layout: 'ha', modules: { obs_full: false }, own_monitoring_probe: PROBE })
const SWITCH_ON_PARTIAL = edition({ layout: 'ha', modules: { obs_full: true }, own_monitoring_probe: PROBE })
const SWITCH_OFF = edition({ layout: 'ha', modules: { obs_full: true }, own_monitoring_probe: null })

function reset() {
  authState.roles = ['superadmin']
  editionState.current = SWITCH_OFF
  effective = null
  w8.on = false
  mockApi()
}

async function page() {
  const m = await mountForTest(<GrafanaOffPage />)
  await settle(6)
  return m
}
const stateOf = (host) => host.querySelector('[data-grafana-off]')?.getAttribute('data-grafana-off')

describe.each([
  ['W8 console off', false],
  ['W8 console on', true],
])('W9-6 "Grafana is off by your choice" page (%s)', (_l, on) => {
  beforeEach(() => {
    reset()
    w8.on = on
  })
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it.each([['superadmin'], ['admin']])('off by choice (%s): says so, what it means, what to do; links to the panel and Health; no Grafana link', async (role) => {
    authState.roles = [role]
    editionState.current = SWITCH_ON_APPLIED
    effective = views('off_by_choice')
    const { host, unmount } = await page()
    expect(stateOf(host)).toBe('off_by_choice')
    expect(text(host)).toContain(O.grafana.offTitle)
    expect(text(host)).toContain(O.grafana.offBody)
    expect(text(host)).toContain(O.grafana.offTodo)
    expect(host.querySelector(`a[href="${PANEL}"]`)).toBeTruthy()
    expect(host.querySelector('a[href="/health"]')).toBeTruthy()
    expect(host.querySelector('a[href="/grafana/"]')).toBeNull()
    await unmount()
  })

  it('Grafana off by choice while Loki still runs: Grafana is still off by choice', async () => {
    editionState.current = SWITCH_ON_PARTIAL
    effective = views('off_by_choice', 'running')
    const { host, unmount } = await page()
    expect(stateOf(host)).toBe('off_by_choice')
    await unmount()
  })

  it.each(['running', 'not_answering', 'not_verified', 'down'])('Grafana %s: never "off by your choice"; offers Grafana', async (view) => {
    editionState.current = SWITCH_ON_PARTIAL
    effective = views(view)
    const { host, unmount } = await page()
    expect(stateOf(host)).toBe('not_off')
    expect(text(host)).not.toContain(O.grafana.offTitle)
    expect(text(host)).toContain(O.grafana.notOffTitle)
    expect(host.querySelector('a[href="/grafana/"]')).toBeTruthy()
    await unmount()
  })

  it('the console view cannot be read: never "off by your choice"', async () => {
    editionState.current = SWITCH_ON_APPLIED
    effective = Object.assign(new Error('boom'), { response: { status: 503 } })
    const { host, unmount } = await page()
    expect(stateOf(host)).toBe('not_off')
    expect(host.querySelector('a[href="/grafana/"]')).toBeTruthy()
    await unmount()
  })

  it('switch off: never "off by your choice", and the console view is not read', async () => {
    editionState.current = SWITCH_OFF
    const { host, unmount } = await page()
    expect(stateOf(host)).toBe('not_off')
    expect(text(host)).not.toContain(O.grafana.offTitle)
    expect(host.querySelector('a[href="/grafana/"]')).toBeTruthy()
    expect(calls).not.toContain('/admin/effective-config')
    await unmount()
  })
})

const AXE = { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] } }
// happy-dom has no layout or CSS: colour contrast stays a manual QA check (as in src/a11y/w8cAxe.test.jsx).
// link-in-text-block compares a link's colour with the text around it, so it needs computed colours too.
const CANNOT_EVALUATE_HERE = new Set(['color-contrast', 'label-content-name-mismatch', 'link-in-text-block'])

describe.each([
  ['en-US', 'ltr', 'light'],
  ['en-US', 'ltr', 'dark'],
  ['ar-SA', 'rtl', 'light'],
  ['ar-SA', 'rtl', 'dark'],
])('Grafana off page axe WCAG 2.2 A/AA (%s, %s, %s)', (lang, dir, theme) => {
  beforeAll(async () => {
    await i18n.changeLanguage(lang)
    document.documentElement.lang = lang
    document.documentElement.dir = dir
    document.documentElement.classList.toggle('dark', theme === 'dark')
  })
  afterAll(async () => {
    await i18n.changeLanguage('en-US')
    document.documentElement.lang = 'en-US'
    document.documentElement.dir = 'ltr'
    document.documentElement.classList.remove('dark')
  })
  beforeEach(() => reset())
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it.each([
    ['off by choice', SWITCH_ON_APPLIED, 'off_by_choice'],
    ['not off', SWITCH_ON_PARTIAL, 'not_answering'],
  ])('%s: zero violations', async (_n, ed, view) => {
    editionState.current = ed
    effective = views(view)
    const m = await page()
    const r = await axe.run(m.host, AXE)
    expect(r.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.html.slice(0, 120)) }))).toEqual([])
    expect(r.incomplete.filter((v) => !CANNOT_EVALUATE_HERE.has(v.id)).map((v) => v.id)).toEqual([])
    await m.unmount()
  })
})
