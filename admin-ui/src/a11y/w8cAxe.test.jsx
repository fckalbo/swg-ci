// @vitest-environment happy-dom
import axe from 'axe-core'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W8C-4 round 2, item 4: axe-core (4.14, already in node_modules via @axe-core/playwright; nothing
 * installed) on the bell panel, the dashboard in edit mode with its catalog, and an Arabic RTL render.
 * WCAG 2.0 / 2.1 / 2.2 A + AA rules only. happy-dom has no layout or CSS, so axe cannot compute colour
 * contrast: those checks come back "incomplete" and stay a manual QA check (reports/w8c-ui.md).
 */
const WCAG = { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] } }
/**
 * Rules happy-dom cannot evaluate. Anything else incomplete fails the test.
 * - color-contrast: no computed colours / layout.
 * - label-content-name-mismatch: needs a canvas for icon ligatures (axe throws "reading 'canvas'");
 *   replaced below by a direct Label-in-Name check (WCAG 2.5.3) on every named control.
 */
const CANNOT_EVALUATE_HERE = new Set(['color-contrast', 'label-content-name-mismatch'])

/** WCAG 2.5.3: a control's accessible name contains its visible text. */
function labelInNameMisses(root) {
  const out = []
  for (const el of root.querySelectorAll('button[aria-label], a[aria-label], [role="radio"][aria-label]')) {
    const visible = el.textContent.replace(/\s+/g, ' ').trim()
    const name = el.getAttribute('aria-label')
    if (visible && !name.toLowerCase().includes(visible.toLowerCase())) out.push(`${visible} / ${name}`)
  }
  return out
}

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAdmin: true, isSuperadmin: false, canAuditRead: true, canPolicyEdit: true, roles: ['admin'] }),
}))
vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({ ready: true, data: { layout: 'ha' }, isError: false, isModuleOn: () => true }),
}))

const LAYOUT = {
  version: 1,
  source: 'role',
  role: 'admin',
  active: 'main',
  dashboards: [
    {
      id: 'main',
      name: '',
      widgets: [
        { id: 'kpi.requests', size: 'S', order: 0, state: 'available' },
        { id: 'dlp.flags', size: 'M', order: 1, state: 'licence-needed', licence: 'dlp_scanning' },
        { id: 'trend.latency', size: 'M', order: 2, state: 'not-measured', notMeasured: 'Time per request step is not recorded' },
        { id: 'errors.runtime', size: 'S', order: 3, state: 'available' },
      ],
    },
  ],
  health_strip: [],
  limits: { max_dashboards: 3, max_widgets_per_dashboard: 24, max_body_bytes: 16384 },
}
const CATALOG = {
  groups: ['web', 'security', 'pcs', 'system'],
  widgets: [
    { id: 'kpi.requests', kind: 'kpi', group: 'web', sizes: ['S', 'M'], defaultSize: 'S', href: '/activity', source: 'database', preview: 'static', licence: null, licence_needed: false },
    { id: 'top.blockedSites', kind: 'top', group: 'web', sizes: ['M', 'L'], defaultSize: 'M', href: '/activity', source: 'database', preview: 'static', licence: null, licence_needed: false },
    { id: 'dlp.flags', kind: 'list', group: 'security', sizes: ['S', 'M'], defaultSize: 'M', href: '/data-leaks', source: 'database', preview: 'static', licence: 'dlp_scanning', licence_needed: true },
  ],
}

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/api/user/dashboard') return { data: LAYOUT }
      if (url === '/api/user/dashboard/catalog') return { data: CATALOG }
      if (url === '/api/dashboard/verdict-counts') return { data: { allow: 120, block: 4, rbi: 1, window_hours: 24 } }
      if (url === '/api/dashboard/runtime-errors') return { data: { swg_unhandled_errors_total: {}, swg_redis_errors_total: 0 } }
      throw new Error(`unexpected GET ${url}`)
    }),
    put: vi.fn(async () => ({ data: LAYOUT })),
    delete: vi.fn(async () => ({ data: LAYOUT })),
    post: vi.fn(async () => ({ data: {} })),
  },
}))

const { default: BellPanel } = await import('@/features/alerts/bell/BellPanel.jsx')
const { default: DashboardPage } = await import('@/features/dashboard/DashboardPage.jsx')

const ITEMS = [
  { id: 'c1', title: 'Internet line unreachable', summary: 'The data plane cannot reach the internet.', what_to_do: 'Check the line.', severity: 'critical', state: 'open', category: 'system', source: 'alertmanager', read: false, last_seen: '2026-12-21T14:00:00Z', count: 1 },
  { id: 'w1', title: 'Gateway certificate ends in 9 days', severity: 'warning', state: 'open', category: 'system', source: 'certificates', read: true, last_seen: '2026-12-21T12:00:00Z', count: 2 },
  { id: 'h1', title: 'Licence check failed', severity: 'warning', state: 'acknowledged', category: 'licence', source: 'licence', acked_by: 'sara', read: true, last_seen: '2026-12-21T11:00:00Z', count: 1 },
  { id: 'i1', title: 'New agent version available', severity: 'info', state: 'open', category: 'devices', source: 'agent', read: true, last_seen: '2026-12-21T13:00:00Z', count: 1 },
]
const SUMMARY = {
  available: true,
  as_of: '2026-12-21T14:01:00Z',
  stale: false,
  scope: 'all',
  counts: { open: { critical: 1, warning: 1, info: 1 }, badge: 2, acked: 1, by_category: {} },
  mine: { unread: 1, snoozed: 0 },
  top: [],
  unchecked_checks: [{ id: 'dns', label: 'DNS check', reason: 'failed' }],
}
const ACTIONS = { markRead: vi.fn(), markUnread: vi.fn(), markAllRead: vi.fn(), snooze: vi.fn(), unsnooze: vi.fn(), ack: vi.fn(), close: vi.fn() }

async function audit(context) {
  const r = await axe.run(context, WCAG)
  const violations = r.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.html.slice(0, 120)) }))
  const unknown = r.incomplete.filter((v) => !CANNOT_EVALUATE_HERE.has(v.id)).map((v) => v.id)
  return { violations, unknown, passes: r.passes.length, labelInName: labelInNameMisses(context) }
}

function bell(props = {}) {
  return mountForTest(
    <BellPanel id="bell-panel" open onClose={() => {}} summary={SUMMARY} items={ITEMS} isError={false} isLoading={false} canAct actions={ACTIONS} {...props} />,
  )
}

afterEach(() => {
  document.body.innerHTML = ''
})

describe.each([
  ['en-US', 'ltr'],
  ['ar-SA', 'rtl'],
])('axe WCAG 2.2 A/AA (%s, %s)', (lang, dir) => {
  beforeAll(async () => {
    await i18n.changeLanguage(lang)
    document.documentElement.lang = lang
    document.documentElement.dir = dir
  })
  afterAll(async () => {
    await i18n.changeLanguage('en-US')
    document.documentElement.lang = 'en-US'
    document.documentElement.dir = 'ltr'
  })

  it('bell panel with groups, filters and rows: zero violations', async () => {
    const m = await bell()
    const res = await audit(document.body.querySelector('[role="dialog"]'))
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    expect(res.passes).toBeGreaterThan(5)
    await m.unmount()
  })

  it('bell panel with one alert open in the detail: zero violations', async () => {
    const m = await bell()
    await click(document.body.querySelector('li[data-alert-id="c1"] [data-alert-open]'))
    const res = await audit(document.body.querySelector('[role="dialog"]'))
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await m.unmount()
  })

  it('bell panel when the inbox is unreachable: zero violations', async () => {
    const m = await bell({ summary: { available: false, as_of: null, counts: null, top: [], unchecked_checks: [] }, items: [], onRetry: () => {} })
    const res = await audit(document.body.querySelector('[role="dialog"]'))
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await m.unmount()
  })

  it('dashboard in edit mode, then with the catalog open: zero violations', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(6)
    const named = (root, key) => [...root.querySelectorAll('button')].find((b) => b.textContent.trim() === i18n.t(key))
    await click(named(m.host, 'console.dash.edit'))
    await settle(2)
    expect(m.host.querySelectorAll('[role="radiogroup"]').length).toBeGreaterThan(0)
    let res = await audit(m.host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await click(named(m.host, 'console.dash.addWidget'))
    await settle(6)
    const catalog = document.body.querySelector('[data-widget-catalog]')
    expect(catalog).toBeTruthy()
    res = await audit(catalog)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await m.unmount()
  })
})
