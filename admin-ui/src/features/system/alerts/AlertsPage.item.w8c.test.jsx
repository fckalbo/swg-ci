// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { buttonsNamed, click, mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W8C-4 round 3/4: /alerts?item=<id> opens that alert on the Alerts page (spec §3.7 page mode).
 * Round 4 (review P2): the page reads that one alert, GET /admin/notifications/inbox/{item_id}
 * (require_role("console"), scoped by notifications/routes.py _item_in_scope), never the list: the list
 * is capped at 200 rows, so an alert the person may see could fall out of it. The server gives the same
 * 404 for an unknown id and an id outside this role's areas (no oracle), so the page says both; a 503
 * (store not there) says unreachable, never "not found".
 */
const h = vi.hoisted(() => ({ roles: ['admin'], store: {}, outOfScope: new Set(), down: false, fail: null }))

function httpError(status, data) {
  return Object.assign(new Error(`HTTP ${status}`), { response: { status, data } })
}

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: h.roles, ...flags(h.roles) }) }
})
vi.mock('./OpenProblemsPanel.jsx', () => ({ default: () => <div data-open-problems /> }))
vi.mock('./HowOftenPanel.jsx', () => ({ default: () => null }))
vi.mock('./WhereTheyGoPanel.jsx', () => ({ default: () => null }))
vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      const prefix = '/admin/notifications/inbox/'
      if (url.startsWith(prefix)) {
        if (h.fail) throw h.fail
        if (h.down) throw httpError(503, { available: false, detail: 'alerts are read-only for now (database not available)' })
        const id = decodeURIComponent(url.slice(prefix.length))
        const item = h.store[id]
        if (!item || h.outOfScope.has(id)) throw httpError(404, { detail: 'no notification with this id' })
        return { data: { available: true, item } }
      }
      throw new Error(`unexpected GET ${url}`)
    }),
    post: vi.fn(async () => ({ data: { ok: true } })),
    delete: vi.fn(async () => ({ data: {} })),
  },
}))

const { api } = await import('@/shared/lib/api.js')
const { default: AlertsPage } = await import('./AlertsPage.jsx')

const STORE = {
  c1: { id: 'c1', title: 'Internet line unreachable', summary: 'The data plane cannot reach the internet.', severity: 'critical', state: 'open', category: 'system', source: 'alertmanager', read: false, count: 1 },
  r1: { id: 'r1', title: 'Certificate renewed', severity: 'info', state: 'resolved', category: 'system', source: 'certificates', read: true, count: 1 },
  'am:old/1': { id: 'am:old/1', title: 'Old login spray', severity: 'warning', state: 'open', category: 'security', source: 'sidecar', read: false, count: 1 },
}

afterEach(() => {
  document.body.innerHTML = ''
  vi.mocked(api.get).mockClear()
  h.fail = null
  h.down = false
  h.outOfScope = new Set()
})

async function open(path, roles = ['admin'], store = STORE) {
  h.roles = roles
  h.store = store
  const m = await mountForTest(<AlertsPage />, { path })
  await settle(4)
  return m
}

function itemCalls() {
  return vi.mocked(api.get).mock.calls.filter((c) => String(c[0]).startsWith('/admin/notifications/inbox'))
}

describe('/alerts?item=<id>', () => {
  it('reads that one alert by id (never the capped list) and opens it in page mode', async () => {
    const m = await open('/alerts?item=c1')
    expect(m.host.querySelector('[data-alert-detail="c1"]')).toBeTruthy()
    expect(m.host.textContent).toContain('Internet line unreachable')
    expect(m.host.querySelector('[data-open-problems]')).toBeNull()
    expect(itemCalls().map((c) => c[0])).toEqual(['/admin/notifications/inbox/c1'])
    await m.unmount()
  })

  it('an alert the 200-row list would not hold is still found (the id is read directly, URL-encoded)', async () => {
    const m = await open(`/alerts?item=${encodeURIComponent('am:old/1')}`)
    expect(m.host.querySelector('[data-alert-detail="am:old/1"]')).toBeTruthy()
    expect(itemCalls().map((c) => c[0])).toEqual([`/admin/notifications/inbox/${encodeURIComponent('am:old/1')}`])
    await m.unmount()
  })

  it('opens a fixed (resolved) alert too', async () => {
    const m = await open('/alerts?item=r1')
    expect(m.host.querySelector('[data-alert-detail="r1"]')).toBeTruthy()
    await m.unmount()
  })

  it('an id the server does not have (404): "not found, or not in your alert areas", and a way back', async () => {
    const m = await open('/alerts?item=nope-123')
    expect(m.host.querySelector('[data-alert-detail]')).toBeNull()
    expect(m.host.querySelector('[data-alert-item-missing]')).toBeTruthy()
    expect(m.host.textContent).toMatch(/not found/i)
    expect(m.host.textContent).toMatch(/not in your alert areas/i)
    await click(buttonsNamed(m.host, /Show all alerts/)[0])
    await settle(2)
    expect(m.host.querySelector('[data-open-problems]')).toBeTruthy()
    await m.unmount()
  })

  it('an id outside a soc_analyst scope gets the same 404, so the same honest message', async () => {
    h.outOfScope = new Set(['c1'])
    const m = await open('/alerts?item=c1', ['soc_analyst'])
    expect(m.host.querySelector('[data-alert-detail]')).toBeNull()
    expect(m.host.querySelector('[data-alert-item-missing]')).toBeTruthy()
    expect(m.host.textContent).toMatch(/not in your alert areas/i)
    await m.unmount()
  })

  it('a store that is not there (503, available:false) says unreachable with Retry, never "not found"', async () => {
    h.down = true
    const m = await open('/alerts?item=c1')
    expect(m.host.textContent).toContain('Unreachable')
    expect(m.host.textContent).not.toMatch(/not found/i)
    expect(m.host.querySelector('[data-alert-item-missing]')).toBeNull()
    const before = itemCalls().length
    h.down = false
    await click(buttonsNamed(m.host, /^Retry$/)[0])
    await settle(4)
    expect(itemCalls().length).toBeGreaterThan(before)
    expect(m.host.querySelector('[data-alert-detail="c1"]')).toBeTruthy()
    await m.unmount()
  })

  it('a refused read (403) says so, never "not found"', async () => {
    h.fail = httpError(403, { detail: 'Insufficient permissions' })
    const m = await open('/alerts?item=c1')
    expect(m.host.textContent).not.toMatch(/not found/i)
    expect(m.host.querySelector('[data-alert-item-error]')).toBeTruthy()
    await m.unmount()
  })

  it('any other failure (500) is an error with Retry, never "not found"', async () => {
    h.fail = httpError(500, { detail: 'boom' })
    const m = await open('/alerts?item=c1')
    expect(m.host.textContent).not.toMatch(/not found/i)
    expect(m.host.querySelector('[data-alert-item-error]')).toBeTruthy()
    expect(buttonsNamed(m.host, /^Retry$/).length).toBe(1)
    await m.unmount()
  })

  it('Back leaves the item and shows the list; no item param reads no item', async () => {
    let m = await open('/alerts?item=c1')
    await click(buttonsNamed(m.host, /Back to the list/)[0])
    await settle(2)
    expect(m.host.querySelector('[data-open-problems]')).toBeTruthy()
    await m.unmount()
    vi.mocked(api.get).mockClear()
    m = await open('/alerts')
    expect(m.host.querySelector('[data-open-problems]')).toBeTruthy()
    expect(itemCalls().length).toBe(0)
    await m.unmount()
  })

  it('acknowledge shows only where the server allows it (admin yes, auditor no)', async () => {
    let m = await open('/alerts?item=c1', ['admin'])
    expect(buttonsNamed(m.host, /I'm on it/).length).toBe(1)
    await m.unmount()
    m = await open('/alerts?item=c1', ['auditor'])
    expect(buttonsNamed(m.host, /I'm on it/).length).toBe(0)
    await m.unmount()
    expect(roleFlagsFromRoles(['auditor']).isAdmin).toBe(false)
  })
})
