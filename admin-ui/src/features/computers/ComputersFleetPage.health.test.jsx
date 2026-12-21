// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ComputersFleetPage from './ComputersFleetPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({ auth: { isSuperadmin: false, isAdmin: true } }))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({ default: () => <button type="button">Download agent</button> }))

const NOW = Date.now()

/** reports/w1-e.md "P2-1 detail": the row of a PC stuck on :8010 (cannot reach :8443). */
const STUCK = {
  device_id: 'stuck-1',
  hostname: 'PC-OLD-BUNDLE',
  status: 'active',
  protection_state: 'endpoint_only',
  bypass_alert: true,
  proxy_ok: false,
  control_plane_url_rejected: true,
  last_heartbeat: new Date(NOW - 4 * 86400000).toISOString(),
  telemetry: { proxy_ok: false, bootstrap_only: true, control_plane_url_rejected: true },
  desired_state_ack: { bootstrap_only: true, proxy_ok: false },
}
const OK = { device_id: 'ok-1', hostname: 'PC-OK', status: 'active', proxy_ok: true, last_heartbeat: new Date(NOW).toISOString() }

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url, opts) => {
      // Server paging contract (C-06): counts and tiles come from the server.
      if (url === '/admin/endpoints' && opts?.params?.status === 'archive') {
        return { data: { items: [], total: 0, status_total: 0, health: null } }
      }
      if (url === '/admin/endpoints') {
        return {
          data: {
            items: [STUCK, OK],
            total: 2,
            status_total: 2,
            health: {
              total: 2,
              onPath: 1,
              silent: 0,
              offPath: 0,
              controlUnreachable: 1,
              oldCert: 0,
              samples: { silent: [], offPath: [], controlUnreachable: ['PC-OLD-BUNDLE'] },
            },
            utilization: { active: 2, max: 50 },
          },
        }
      }
      return { data: {} }
    }),
    delete: vi.fn(),
    post: vi.fn(),
  },
}))

async function renderFleet(path = '/computers') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[path]}>
            <Routes>
              <Route path="/computers" element={<ComputersFleetPage />} />
              <Route path="/computers/:deviceId" element={<ComputersFleetPage />} />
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

const buttonNamed = (container, name) =>
  [...container.querySelectorAll('button')].find((b) => (b.textContent || '').trim() === name)

describe('ComputersFleetPage: PCs that cannot reach :8443 (F-082)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.auth = { isSuperadmin: false, isAdmin: true }
  })

  it('shows the stuck PC as "Cannot reach port 8443", not "Off the path"', async () => {
    const { container, cleanup } = await renderFleet()
    const row = [...container.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes('PC-OLD-BUNDLE'))
    expect(row).toBeTruthy()
    expect(row.textContent).toContain('Cannot reach port 8443')
    expect(row.textContent).not.toContain('Off the path')
    const tiles = container.querySelector('section[aria-label]').textContent
    expect(tiles).toContain('Cannot reach port 8443')
    expect(tiles).not.toContain('Proxy changed on PC-OLD-BUNDLE')
    cleanup()
  })

  it.each([
    ['auditor', { isSuperadmin: false, isAdmin: false }, false],
    ['admin', { isSuperadmin: false, isAdmin: true }, true],
  ])('the %s sees "Add computers" only when allowed to enrol', async (_role, auth, visible) => {
    h.auth = auth
    const { container, cleanup } = await renderFleet()
    expect(Boolean(buttonNamed(container, 'Add computers'))).toBe(visible)
    expect(Boolean(buttonNamed(container, 'Download agent'))).toBe(visible)
    cleanup()
  })
})
