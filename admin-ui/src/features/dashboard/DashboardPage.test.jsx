// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, pressKey, settle } from '@/shared/lib/mountForTest.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAdmin: true, canAuditRead: true, canPolicyEdit: true, roles: ['admin'] }),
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
        { id: 'top.users', size: 'M', order: 2, state: 'not-measured', notMeasured: 'by data sent is not recorded' },
        { id: 'certs.expiry', size: 'S', order: 3, state: 'available' },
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

let putImpl = async (url, body) => ({ data: { ...LAYOUT, source: 'mine', dashboards: body.dashboards } })

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/api/user/dashboard') return { data: LAYOUT }
      if (url === '/api/user/dashboard/catalog') return { data: CATALOG }
      if (url === '/api/dashboard/verdict-counts') return { data: { allow: 120, block: 4, rbi: 1, window_hours: 24 } }
      if (url === '/admin/certificates/status') {
        const err = new Error('forbidden')
        err.response = { status: 403, data: { detail: 'Insufficient permissions' } }
        throw err
      }
      if (url.startsWith('/api/dashboard/top-blocked-domains')) return { data: { items: [], window_complete: true } }
      throw new Error(`unexpected GET ${url}`)
    }),
    put: vi.fn((url, body) => putImpl(url, body)),
    delete: vi.fn(async () => ({ data: LAYOUT })),
    post: vi.fn(async () => ({ data: {} })),
  },
}))

const { api } = await import('@/shared/lib/api.js')
const { default: DashboardPage } = await import('./DashboardPage.jsx')

beforeEach(() => {
  vi.mocked(api.get).mockClear()
  vi.mocked(api.put).mockClear()
  putImpl = async (url, body) => ({ data: { ...LAYOUT, source: 'mine', dashboards: body.dashboards } })
})
afterEach(() => {
  document.body.innerHTML = ''
})

const gets = () => vi.mocked(api.get).mock.calls.map((c) => c[0])
const widgetIds = (host) => [...host.querySelectorAll('section[data-widget-id]')].map((s) => s.getAttribute('data-widget-id'))

describe('DashboardPage over the W8C-2 layout store (mocked HTTP)', () => {
  it('renders the server layout in order and says where it came from', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    expect(widgetIds(m.host)).toEqual(['kpi.requests', 'dlp.flags', 'top.users', 'certs.expiry'])
    expect(m.host.textContent).toContain('default for your role')
    await m.unmount()
  })

  it('shows a licence-needed or not-measured widget honestly and never asks for its data', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    const dlp = m.host.querySelector('section[data-widget-id="dlp.flags"]')
    expect(dlp.textContent).toMatch(/Needs a licence/)
    expect(dlp.textContent).not.toMatch(/\d/)
    const users = m.host.querySelector('section[data-widget-id="top.users"]')
    expect(users.textContent).toContain('Not measured')
    expect(gets().some((u) => u.includes('dlp'))).toBe(false)
    expect(gets().some((u) => u.includes('top-subjects'))).toBe(false)
    await m.unmount()
  })

  it('a widget whose read the server refuses says so, with no number', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    const certs = m.host.querySelector('section[data-widget-id="certs.expiry"]')
    expect(certs.textContent).toMatch(/Your role cannot read this/)
    expect(certs.querySelector('[data-kpi-value]')).toBeNull()
    const req = m.host.querySelector('section[data-widget-id="kpi.requests"]')
    expect(req.querySelector('[data-kpi-value]').textContent).toContain('125')
    await m.unmount()
  })

  it('edit: the catalog lists only what the server returned, marks Added, and blocks licence-needed', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    await click(buttonsNamed(m.host, /^Edit dashboard$/)[0])
    await click(buttonsNamed(m.host, /^Add widget$/)[0])
    await settle(3)
    expect(gets()).toContain('/api/user/dashboard/catalog')
    const cat = document.body.querySelector('[data-widget-catalog]')
    const cards = [...cat.querySelectorAll('[data-catalog-id]')].map((c) => c.getAttribute('data-catalog-id'))
    expect(cards).toEqual(['kpi.requests', 'top.blockedSites', 'dlp.flags'])
    expect(cat.querySelector('[data-catalog-id="kpi.requests"]').textContent).toContain('Added')
    const dlpAdd = buttonsNamed(cat.querySelector('[data-catalog-id="dlp.flags"]'), /^Add/)
    expect(dlpAdd.length === 0 || dlpAdd[0].disabled).toBe(true)
    await m.unmount()
  })

  it('add + keyboard reorder + save sends ids, sizes and order only', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    await click(buttonsNamed(m.host, /^Edit dashboard$/)[0])
    // reorder: pick up the first widget, move down one, drop
    const handle = buttonsNamed(m.host, /^Move Web requests/)[0]
    await pressKey(handle, ' ')
    await pressKey(buttonsNamed(m.host, /^Move Web requests/)[0], 'ArrowDown')
    expect(m.host.querySelector('[aria-live="polite"]').textContent).toMatch(/position 2 of 4/)
    await pressKey(buttonsNamed(m.host, /^Move Web requests/)[0], ' ')
    // add from the catalog
    await click(buttonsNamed(m.host, /^Add widget$/)[0])
    await settle(3)
    const cat = document.body.querySelector('[data-widget-catalog]')
    await click(buttonsNamed(cat.querySelector('[data-catalog-id="top.blockedSites"]'), /^Add/)[0])
    await click(buttonsNamed(document.body, /^Save$/)[0])
    await settle(5)
    expect(vi.mocked(api.put)).toHaveBeenCalledTimes(1)
    const [url, body] = vi.mocked(api.put).mock.calls[0]
    expect(url).toBe('/api/user/dashboard')
    expect(body.dashboards[0].widgets).toEqual([
      { id: 'dlp.flags', size: 'M', order: 0 },
      { id: 'kpi.requests', size: 'S', order: 1 },
      { id: 'top.users', size: 'M', order: 2 },
      { id: 'certs.expiry', size: 'S', order: 3 },
      { id: 'top.blockedSites', size: 'M', order: 4 },
    ])
    expect(JSON.stringify(body)).not.toMatch(/state|notMeasured|licence/)
    await m.unmount()
  })

  it('a refused save (422) stays in edit mode and names the refused widgets', async () => {
    putImpl = async () => {
      const err = new Error('refused')
      err.response = { status: 422, data: { detail: { code: 'widget_refused', widgets: [{ id: 'top.blockedSites', reason: 'forbidden' }] } } }
      throw err
    }
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    await click(buttonsNamed(m.host, /^Edit dashboard$/)[0])
    await click(buttonsNamed(m.host, /^Add widget$/)[0])
    await settle(3)
    const cat = document.body.querySelector('[data-widget-catalog]')
    await click(buttonsNamed(cat.querySelector('[data-catalog-id="top.blockedSites"]'), /^Add/)[0])
    await click(buttonsNamed(document.body, /^Save$/)[0])
    await settle(5)
    const alert = m.host.querySelector('[role="alert"]')
    expect(alert.textContent).toMatch(/refused/)
    expect(alert.textContent).toContain('Most blocked sites')
    expect(buttonsNamed(m.host, /^Save$/).length).toBe(1)
    await m.unmount()
  })

  it('remove confirms first, then drops the widget from the draft', async () => {
    const m = await mountForTest(<DashboardPage />)
    await settle(5)
    await click(buttonsNamed(m.host, /^Edit dashboard$/)[0])
    await click(buttonsNamed(m.host, /^Remove Web requests/)[0])
    expect(widgetIds(m.host)).toContain('kpi.requests')
    const confirm = buttonsNamed(document.body, /^Remove$/)[0]
    expect(confirm).toBeTruthy()
    await click(confirm)
    await settle()
    expect(widgetIds(m.host)).not.toContain('kpi.requests')
    await m.unmount()
  })
})
