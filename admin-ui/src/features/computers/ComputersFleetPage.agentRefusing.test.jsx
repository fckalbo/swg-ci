// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ComputersFleetPage from './ComputersFleetPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: false, isAdmin: true }),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({ default: () => <button type="button">Download agent</button> }))

// AG-07 on the server-paged page: the agent-refusing tile and filter come from the server's
// health (sidecar pilot/fleet_health.py), like every other tile.
const REFUSING = {
  device_id: 'bad-pkg',
  hostname: 'PC-BAD-PKG',
  status: 'active',
  proxy_ok: true,
  last_heartbeat: new Date().toISOString(),
  refused: ['software:chrome:bad_signature'],
  path_status: 'refusingOrders',
}

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url, opts) => {
      if (url === '/admin/endpoints' && opts?.params?.status === 'archive') {
        return { data: { items: [], total: 0, status_total: 0, health: null } }
      }
      if (url === '/admin/endpoints') {
        return {
          data: {
            items: [REFUSING],
            total: 1,
            status_total: 3,
            health: {
              total: 3,
              onPath: 1,
              silent: 0,
              offPath: 0,
              controlUnreachable: 0,
              oldCert: 0,
              agentRefusing: 2,
              samples: { silent: [], offPath: [], controlUnreachable: [], agentRefusing: ['PC-BAD-PKG', 'PC-PIN-LOST'] },
            },
            utilization: { active: 3, max: 50 },
          },
        }
      }
      return { data: {} }
    }),
    delete: vi.fn(),
    post: vi.fn(),
  },
}))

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
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 10))
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

describe('ComputersFleetPage: agents refusing orders (AG-07, server paging)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows the server count in its own tile, and the filter asks the server', async () => {
    const { container, cleanup } = await renderFleet()
    const tiles = container.querySelector('section[aria-label]')
    const tile = [...tiles.querySelectorAll('button')].find((b) => (b.textContent || '').includes('Needs update / refusing orders'))
    expect(tile).toBeTruthy()
    expect(tile.textContent).toContain('2')
    expect(tile.textContent).toContain('PC-BAD-PKG')

    api.get.mockClear()
    await act(async () => {
      tile.click()
      await new Promise((r) => setTimeout(r, 10))
    })
    const asked = api.get.mock.calls.map(([, opts]) => opts?.params?.health).filter(Boolean)
    expect(asked).toContain('agentRefusing')

    const row = [...container.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes('PC-BAD-PKG'))
    expect(row.textContent).toContain('Refusing orders')
    expect(row.textContent).toContain('software:chrome:bad_signature')
    cleanup()
  })
})
