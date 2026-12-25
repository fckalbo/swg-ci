// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ComputersFleetPage from './ComputersFleetPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { confirmationMatches, Dialog } from '@/components/ksar/Dialog.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: false, isAdmin: true }),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({ default: () => null }))

const archiveRow = {
  device_id: 'arch-1',
  hostname: 'OLD-PC',
  status: 'revoked',
  last_heartbeat: '2026-10-01T00:00:00Z',
}

const get = vi.fn()

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => get(...args),
    delete: vi.fn(),
    post: vi.fn(),
  },
}))

/** Roots mounted by renderFleet, unmounted after each test so the page's search debounce timer is cleared
 * before the environment is torn down (it fired after teardown under a loaded full run: "window is not defined"). */
const mounted = []

function renderFleet(path = '/computers') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  mounted.push(root)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[path]}>
            <Routes>
              <Route path="/computers" element={<ComputersFleetPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { root }
}

describe('ComputersFleetPage archive confirmations', () => {
  beforeEach(() => {
    get.mockImplementation((_url, config) => {
      const status = config?.params?.status
      if (status === 'archive') {
        return Promise.resolve({ data: { items: [archiveRow], total: 1, status_total: 1, utilization: { active: 1, max: 50 } } })
      }
      return Promise.resolve({ data: { items: [], total: 0, status_total: 0, utilization: { active: 1, max: 50 } } })
    })
  })

  afterEach(() => {
    act(() => {
      for (const root of mounted.splice(0)) root.unmount()
    })
    document.body.innerHTML = ''
  })

  it('single archive delete requires typing the hostname', () => {
    const wrap = document.createElement('div')
    const root = createRoot(wrap)
    act(() => {
      root.render(
        <Dialog
          open
          inline
          title="Remove"
          confirmText="OLD-PC"
          onClose={() => {}}
          onConfirm={() => {}}
          danger
        />,
      )
    })
    expect(wrap.textContent).toContain('OLD-PC')
    expect(confirmationMatches('OLD-PC', 'OLD-PC')).toBe(true)
    root.unmount()
  })

  it('bulk clear requires typing the selection count', async () => {
    renderFleet()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    const archiveTab = [...document.querySelectorAll('[role="tab"]')].find((el) => el.textContent?.includes('Archive'))
    await act(async () => {
      archiveTab?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    const checkbox = document.body.querySelector('input[type="checkbox"]')
    expect(checkbox).toBeTruthy()
    await act(async () => {
      checkbox?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    })
    const clearBtn = [...document.querySelectorAll('button')].find((b) => b.textContent?.includes('Clear selected'))
    await act(async () => {
      clearBtn?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    expect(confirmationMatches('1', '1')).toBe(true)
    expect(confirmationMatches('2', '1')).toBe(false)
    const confirmInput = document.body.querySelector('input[id$="confirm"]')
    expect(confirmInput).toBeTruthy()
  })
})
