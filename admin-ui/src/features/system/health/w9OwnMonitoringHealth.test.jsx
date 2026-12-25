// @vitest-environment happy-dom
import axe from 'axe-core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'
import { api } from '@/shared/lib/api.js'

/**
 * W9-6 part B, design §8 and §5.3/§5.4.
 * - Health rows (GET /api/dashboard/system-health): Loki and Grafana are
 *   {status: "not_configured", detail: "off_by_choice", reason: "own_monitoring"} once the switch is on
 *   and they are gone, or {status: "unhealthy", detail: "own_monitoring_not_applied"} while they still
 *   answer. The console labels both in plain words and links to the panel.
 * - The Grafana sidebar link: once the console view says Grafana is off by choice
 *   (GET /admin/edition own_monitoring_probe set, then GET /admin/effective-config
 *   modules.obs_full.own_monitoring.views.grafana_ha === "off_by_choice"), it opens the console page
 *   "Grafana is off by your choice" instead of /grafana/ (a 502). Any other view keeps /grafana/.
 * - The "Grafana is off by your choice" page itself: settings/GrafanaOffPage.w9.test.jsx.
 * - The Logs page: obs_full off with the switch on says "off by your choice", not "not in this edition".
 */

const authState = vi.hoisted(() => ({ roles: ['superadmin'] }))
const editionState = vi.hoisted(() => ({ current: null }))
const healthState = vi.hoisted(() => ({ data: { components: [] } }))
const w8 = vi.hoisted(() => ({ on: false }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({
      hydrated: true,
      user: { username: 'sara', roles: authState.roles },
      roles: authState.roles,
      ...flags(authState.roles),
    }),
  }
})
vi.mock('@/app/EditionContext.jsx', () => ({ useEdition: () => editionState.current }))
vi.mock('@/app/consoleW8.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useConsoleW8: () => ({ ready: true, on: w8.on }) }
})
vi.mock('@/features/overview/api/useSystemHealth.js', () => ({
  useSystemHealth: () => ({ data: healthState.data, isPending: false, isError: false }),
}))
vi.mock('@/shared/config/oidc.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, loadSignInOptions: async () => ({ sso_enabled: false, sso_unknown: false }) }
})
vi.mock('@/shared/lib/logsApi.js', () => ({
  getLogServices: vi.fn(async () => ({ services: [] })),
  getLokiStats: vi.fn(async () => ({})),
  getLogAcknowledgments: vi.fn(async () => []),
  queryLogs: vi.fn(async () => ({ lines: [] })),
  acknowledgeLogs: vi.fn(),
  deleteLogsRange: vi.fn(),
  downloadLogsExport: vi.fn(),
}))

const { default: HealthPage } = await import('./HealthPage.jsx')
const { default: OperatorToolLinks } = await import('@/app/OperatorToolLinks.jsx')
const { default: LogsPage } = await import('@/features/system/logs/LogsPage.jsx')

const O = en.ownMonitoring ?? {}
const SERVER_TEXT = 'SERVER-HONESTY-must-not-show'
const PANEL = '/settings/own-monitoring'
const GRAFANA_OFF = '/settings/own-monitoring/grafana'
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
  vi.spyOn(api, 'post').mockResolvedValue({ data: {} })
}
const views = (grafana, loki = 'off_by_choice', over = {}) => ({
  layout: 'ha',
  registry_state: 'ok',
  modules: {
    obs_full: {
      state: grafana === 'off_by_choice' && loki === 'off_by_choice' ? 'off_by_choice' : 'on',
      reason: 'own_monitoring',
      own_monitoring: { views: { grafana_ha: grafana, loki }, ...PROBE },
      ...over,
    },
  },
})
const edition = (data) => ({
  ready: true,
  isError: false,
  data,
  moduleState: (id) => (data?.modules?.[id] === false ? 'absent' : 'on'),
  isModuleOn: (id) => data?.modules?.[id] !== false,
})
const SWITCH_ON_APPLIED = edition({ layout: 'ha', modules: { obs_full: false }, own_monitoring_probe: PROBE })
const SWITCH_ON_PARTIAL = edition({ layout: 'ha', modules: { obs_full: true }, own_monitoring_probe: PROBE })
const SWITCH_OFF = edition({ layout: 'ha', modules: { obs_full: true }, own_monitoring_probe: null })
const NOT_IN_EDITION = edition({ layout: 'standard', modules: { obs_full: false }, own_monitoring_probe: null })

const row = (id, status, detail) => ({
  name: id,
  id,
  status,
  latency_ms: 0,
  detail,
  reason: 'own_monitoring',
  honesty: SERVER_TEXT,
  ...(id === 'grafana' ? { group: 'ops' } : {}),
})

function reset() {
  authState.roles = ['superadmin']
  editionState.current = SWITCH_OFF
  healthState.data = { components: [] }
  effective = null
  w8.on = false
  mockApi()
}

async function renderHealth(components) {
  healthState.data = { components, checked_at: '2026-12-25T08:00:00Z' }
  const m = await mountForTest(
    <ToastProvider>
      <HealthPage />
    </ToastProvider>,
  )
  await settle(6)
  return m
}
const healthRow = (host, id) =>
  [...host.querySelectorAll('tr')].find((tr) => [...tr.querySelectorAll('td')].some((td) => td.textContent.trim() === id))

describe.each([
  ['W8 console off', false],
  ['W8 console on', true],
])('W9-6 Health, Grafana link and Logs follow Use my monitoring (%s)', (_l, on) => {
  beforeEach(() => {
    reset()
    w8.on = on
  })
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  describe('Health labels', () => {
    it.each(['loki', 'grafana'])('%s detail off_by_choice reads "Off by your choice", never "Not configured", and links to the panel', async (id) => {
      const { host, unmount } = await renderHealth([row(id, 'not_configured', 'off_by_choice')])
      const tr = healthRow(host, id)
      expect(tr, `${id} row`).toBeTruthy()
      expect(text(tr)).toContain(O.health.offByChoice)
      expect(text(tr)).toContain(O.health.offByChoiceNote)
      expect(text(tr)).not.toContain(en.healthPage.status.not_configured)
      expect(tr.querySelector(`a[href="${PANEL}"]`)).toBeTruthy()
      expect(text(tr)).not.toContain(SERVER_TEXT)
      await unmount()
    })

    it.each(['loki', 'grafana'])('%s own_monitoring_not_applied stays a red problem and says it still runs', async (id) => {
      const { host, unmount } = await renderHealth([row(id, 'unhealthy', 'own_monitoring_not_applied')])
      const tr = healthRow(host, id)
      expect(text(tr)).toContain(en.healthPage.status.unhealthy)
      expect(tr.querySelector('[data-tone="block"]')).toBeTruthy()
      expect(text(tr)).toContain(O.health.notApplied)
      expect(text(tr)).not.toContain(O.health.offByChoice)
      expect(tr.querySelector(`a[href="${PANEL}"]`)).toBeTruthy()
      await unmount()
    })

    it('a not_configured row without the switch keeps its label (no link to the panel)', async () => {
      const { host, unmount } = await renderHealth([{ name: 'Prometheus', id: 'prometheus', status: 'not_configured', latency_ms: 0 }])
      const tr = healthRow(host, 'prometheus')
      expect(text(tr)).toContain(en.healthPage.status.not_configured)
      expect(text(tr)).not.toContain(O.health.offByChoice)
      expect(tr.querySelector(`a[href="${PANEL}"]`)).toBeNull()
      await unmount()
    })

    it('an auditor sees the same labels (the panel then says who can change it)', async () => {
      authState.roles = ['auditor']
      const { host, unmount } = await renderHealth([row('loki', 'not_configured', 'off_by_choice')])
      expect(text(healthRow(host, 'loki'))).toContain(O.health.offByChoice)
      await unmount()
    })
  })

  describe('the Grafana sidebar link', () => {
    async function links() {
      const m = await mountForTest(<OperatorToolLinks />)
      await settle(6)
      const hrefs = [...m.host.querySelectorAll('a')].map((a) => a.getAttribute('href'))
      const grafana = [...m.host.querySelectorAll('a')].find((a) => /grafana/i.test(a.textContent || ''))
      return { ...m, hrefs, grafana }
    }

    it('Grafana off by choice: the link opens the console page, never /grafana/', async () => {
      editionState.current = SWITCH_ON_APPLIED
      effective = views('off_by_choice')
      const { hrefs, grafana, unmount } = await links()
      expect(hrefs).toContain(GRAFANA_OFF)
      expect(hrefs).not.toContain('/grafana/')
      expect(text(grafana)).toContain(O.grafana.navLabel)
      expect(grafana.getAttribute('target')).toBeNull()
      await unmount()
    })

    it('Grafana off by choice while Loki still runs (not applied): the Grafana link still opens the console page', async () => {
      editionState.current = SWITCH_ON_PARTIAL
      effective = views('off_by_choice', 'running', { reason: 'own_monitoring_not_applied', still_running: ['loki'] })
      const { hrefs, unmount } = await links()
      expect(hrefs).toContain(GRAFANA_OFF)
      await unmount()
    })

    it.each(['running', 'not_answering', 'not_verified', 'down'])('Grafana %s: the link to /grafana/ stays', async (view) => {
      editionState.current = SWITCH_ON_PARTIAL
      effective = views(view)
      const { hrefs, unmount } = await links()
      expect(hrefs).toContain('/grafana/')
      expect(hrefs).not.toContain(GRAFANA_OFF)
      await unmount()
    })

    it('the console view cannot be read: the link to /grafana/ stays', async () => {
      editionState.current = SWITCH_ON_APPLIED
      effective = Object.assign(new Error('boom'), { response: { status: 503 } })
      const { hrefs, unmount } = await links()
      expect(hrefs).toContain('/grafana/')
      await unmount()
    })

    it('switch off (no probe on /admin/edition): /grafana/, and the console view is not read', async () => {
      editionState.current = SWITCH_OFF
      effective = views('off_by_choice')
      const { hrefs, unmount } = await links()
      expect(hrefs).toContain('/grafana/')
      expect(calls).not.toContain('/admin/effective-config')
      await unmount()
    })

    it('an auditor has no Grafana link and reads nothing for it', async () => {
      authState.roles = ['auditor']
      editionState.current = SWITCH_ON_APPLIED
      effective = views('off_by_choice')
      const { hrefs, unmount } = await links()
      expect(hrefs).not.toContain('/grafana/')
      expect(hrefs).not.toContain(GRAFANA_OFF)
      expect(calls).not.toContain('/admin/effective-config')
      await unmount()
    })
  })

  describe('the Logs page', () => {
    async function logs() {
      const m = await mountForTest(
        <ToastProvider>
          <LogsPage />
        </ToastProvider>,
      )
      await settle(6)
      return m
    }

    it('obs_full off by the switch: "off by your choice", never "not in this edition", with a link to the panel', async () => {
      editionState.current = SWITCH_ON_APPLIED
      const { host, unmount } = await logs()
      expect(text(host)).toContain(O.logs.offTitle)
      expect(text(host)).toContain(O.logs.offBody)
      expect(text(host)).not.toContain(en.logs.notInEditionTitle)
      expect(host.querySelector(`a[href="${PANEL}"]`)).toBeTruthy()
      await unmount()
    })

    it('obs_full not in the edition (no switch): the edition words stay', async () => {
      editionState.current = NOT_IN_EDITION
      const { host, unmount } = await logs()
      expect(text(host)).toContain(en.logs.notInEditionTitle)
      expect(text(host)).not.toContain(O.logs.offTitle)
      await unmount()
    })
  })
})

const AXE = { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] } }
// happy-dom has no layout or CSS: colour contrast stays a manual QA check (as in src/a11y/w8cAxe.test.jsx).
// link-in-text-block compares a link's colour with the text around it, so it needs computed colours too.
const CANNOT_EVALUATE_HERE = new Set(['color-contrast', 'label-content-name-mismatch', 'link-in-text-block'])

async function audit(context) {
  const r = await axe.run(context, AXE)
  return {
    violations: r.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.html.slice(0, 120)) })),
    unknown: r.incomplete.filter((v) => !CANNOT_EVALUATE_HERE.has(v.id)).map((v) => v.id),
  }
}

describe.each([
  ['en-US', 'ltr', 'light'],
  ['en-US', 'ltr', 'dark'],
  ['ar-SA', 'rtl', 'light'],
  ['ar-SA', 'rtl', 'dark'],
])('W9-6 Health rows axe WCAG 2.2 A/AA (%s, %s, %s)', (lang, dir, theme) => {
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

  it('Health with off-by-choice and not-applied rows: zero violations', async () => {
    const m = await renderHealth([row('loki', 'not_configured', 'off_by_choice'), row('grafana', 'unhealthy', 'own_monitoring_not_applied')])
    // The group that holds the two rows (the rest of the page is checked by its own tests).
    const res = await audit(healthRow(m.host, 'loki').closest('section'))
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    await m.unmount()
  })
})
