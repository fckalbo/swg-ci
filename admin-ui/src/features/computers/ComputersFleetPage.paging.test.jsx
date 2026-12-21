// @vitest-environment happy-dom
/**
 * C-06 / AG-06 (broken-hunt 2026-12-21): the Computers page fetched one list without limit or skip,
 * so the API default of 100 capped the table, the tab counts, the health tiles and the search.
 * The page now asks the server for one page at a time, with search, health filter and order, and takes
 * every count from the server. Fixture: 150 live PCs, the 50 silent ones sort after the 100 recent.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import ComputersFleetPage from './ComputersFleetPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true
const t = i18n.getFixedT('en-US', 'computers')

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isSuperadmin: false, isAdmin: true }) }))
vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))
vi.mock('./DownloadAgentButton.jsx', () => ({ default: () => null }))

const NOW = Date.now()
const FLEET = Array.from({ length: 150 }, (_, k) => {
  const i = k + 1
  const silent = i > 100
  return {
    device_id: `dev-${String(i).padStart(3, '0')}`,
    hostname: `PC-${String(i).padStart(3, '0')}`,
    status: 'active',
    proxy_ok: true,
    path_status: silent ? 'silent' : 'onPath',
    last_heartbeat: new Date(NOW - (silent ? 5 * 86400000 : 0) - i * 60000).toISOString(),
  }
})
const HEALTH = {
  total: 150,
  onPath: 100,
  silent: 50,
  offPath: 0,
  controlUnreachable: 0,
  oldCert: 0,
  samples: { silent: ['PC-101', 'PC-102'], offPath: [], controlUnreachable: [] },
}

const get = vi.fn()
vi.mock('@/shared/lib/api.js', () => ({ api: { get: (...a) => get(...a), delete: vi.fn(), post: vi.fn() } }))

/** A stand-in for GET /admin/endpoints with the server paging contract. */
function fakeServer(_url, config) {
  const p = config?.params || {}
  if (p.status === 'archive') {
    return Promise.resolve({ data: { items: [], total: 7, status_total: 7, health: null, skip: 0, limit: Number(p.limit) || 100 } })
  }
  let rows = FLEET
  if (p.order === 'problems') rows = [...rows].sort((a, b) => (a.path_status === 'silent' ? 0 : 1) - (b.path_status === 'silent' ? 0 : 1))
  if (p.health) rows = rows.filter((r) => r.path_status === p.health)
  if (p.q) rows = rows.filter((r) => r.hostname.toLowerCase().includes(String(p.q).toLowerCase()))
  const skip = Number(p.skip) || 0
  const limit = Number(p.limit) || 100
  return Promise.resolve({
    data: {
      items: rows.slice(skip, skip + limit),
      total: rows.length,
      status_total: 150,
      health: HEALTH,
      skip,
      limit,
      utilization: { active: 150, max: 500 },
    },
  })
}

const flush = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 30))
  })

async function renderFleet() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/computers']}>
            <Routes>
              <Route path="/computers" element={<ComputersFleetPage />} />
              <Route path="/computers/:deviceId" element={<ComputersFleetPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await flush()
  return { container, cleanup: () => act(() => root.unmount()) }
}

const liveCalls = () => get.mock.calls.map((c) => c[1]?.params || {}).filter((p) => p.status === 'live')
const tileText = (container) => container.querySelector('section[aria-label]').textContent

describe('ComputersFleetPage with 150 PCs (server paging)', () => {
  beforeEach(() => get.mockImplementation(fakeServer))
  afterEach(() => {
    document.body.innerHTML = ''
    get.mockReset()
  })

  it('asks the server for one page, problems first, and takes the counts from the server', async () => {
    const { container, cleanup } = await renderFleet()
    const first = liveCalls().find((p) => p.limit === 10)
    expect(first).toMatchObject({ status: 'live', skip: 0, limit: 10, order: 'problems' })
    const tabs = [...container.querySelectorAll('[role="tab"]')].map((el) => el.textContent)
    expect(tabs).toContain(t('tabs.inUse', { count: 150 }))
    expect(tabs).toContain(t('tabs.archive', { count: 7 }))
    expect(tileText(container)).toContain(t('health.onPathCount', { on: 100, total: 150 }))
    expect(tileText(container)).toContain('50')
    expect(tileText(container)).toContain('PC-101, PC-102')
    expect(container.textContent).toMatch(/Showing 1–10 of 150/)
    // Problems first: the first page is silent PCs from past the first 100.
    expect(container.querySelector('tbody').textContent).toContain('PC-101')
    cleanup()
  })

  it('pages on the server', async () => {
    const { container, cleanup } = await renderFleet()
    const next = [...container.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Next')
    await act(async () => next.click())
    await flush()
    expect(liveCalls().some((p) => p.skip === 10 && p.limit === 10)).toBe(true)
    expect(container.textContent).toMatch(/Showing 11–20 of 150/)
    cleanup()
  })

  it('searches on the server and finds PC #141', async () => {
    const { container, cleanup } = await renderFleet()
    const input = container.querySelector('input[type="search"]')
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
      setter.call(input, 'pc-141')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 400))
    })
    await flush()
    expect(liveCalls().some((p) => p.q === 'pc-141')).toBe(true)
    expect(container.querySelector('tbody').textContent).toContain('PC-141')
    expect(container.textContent).toMatch(/Showing 1–1 of 1/)
    cleanup()
  })

  it('filters by health on the server (Silent tile)', async () => {
    const { container, cleanup } = await renderFleet()
    const silentTile = [...container.querySelectorAll('section[aria-label] button')].find((b) =>
      b.textContent.includes(t('health.silent')),
    )
    await act(async () => silentTile.click())
    await flush()
    expect(liveCalls().some((p) => p.health === 'silent')).toBe(true)
    expect(container.textContent).toMatch(/Showing 1–10 of 50/)
    cleanup()
  })
})
