// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

const systemHealthOpts = { current: null }
const healthDetailsOpts = { current: null }
const verdictOpts = { current: null }

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: vi.fn(),
}))

vi.mock('@/features/setup/hooks/usePilotReady.js', () => ({
  usePilotReady: vi.fn(() => ({ isReady: true, isLoading: false })),
}))

vi.mock('./api/useSystemHealth.js', () => ({
  useSystemHealth: vi.fn((opts) => {
    systemHealthOpts.current = opts
    return { isPending: false, isError: false, data: { components: [] }, dataUpdatedAt: Date.now() }
  }),
}))

vi.mock('./api/useHealthDetails.js', () => ({
  useHealthDetails: vi.fn((opts) => {
    healthDetailsOpts.current = opts
    return { isPending: false, isError: false, data: {} }
  }),
}))

vi.mock('./api/useVerdictCounts.js', () => ({
  useVerdictCounts: vi.fn((opts) => {
    verdictOpts.current = opts
    return { isPending: false, isError: false, isSuccess: true, data: { allow: 1, block: 0, rbi: 0 } }
  }),
}))

vi.mock('./api/useTrafficSummary.js', () => ({
  useTrafficSummary: vi.fn(() => ({
    isPending: false,
    isError: false,
    isSuccess: true,
    data: { total_requests: 1, requests_per_hour: [{ hour: '2026-01-01T00:00:00Z', count: 1 }] },
  })),
}))

vi.mock('./api/useTopBlockedDomains.js', () => ({
  useTopBlockedDomains: vi.fn(() => ({ isPending: false, isError: false, data: { items: [] } })),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/api/user/preferences') return { data: { preferences: { dashboard_refresh_sec: 0 } } }
      if (url === '/admin/certificates/status') return { data: { leaf: { days_left: 30 } } }
      if (url === '/admin/certificates/trust-summary') return { data: { endpoints: { current: 2, total: 2 } } }
      if (String(url).startsWith('/api/dashboard/traffic-requests')) return { data: { items: [] } }
      return { data: {} }
    }),
  },
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getNotificationInbox: vi.fn(async () => ({ counts: {} })),
  getLicenseStatus: vi.fn(async () => ({ utilization: { named_seats: { active: 1, max: 20 } } })),
  getAppeals: vi.fn(async () => ({ appeals: [] })),
}))

import { useAuth } from '@/app/AuthContext.jsx'
import { usePilotReady } from '@/features/setup/hooks/usePilotReady.js'
import { getAppeals, getLicenseStatus } from '@/shared/lib/adminApi.js'
import OverviewPage from './OverviewPage.jsx'

function renderPage(entry = '/') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={[entry]}>
          <Routes>
            <Route path="/" element={<OverviewPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, root }
}

describe('OverviewPage', () => {
  beforeEach(() => {
    vi.mocked(useAuth).mockReturnValue({
      canAuditRead: true,
      canPolicyEdit: true,
      isAdmin: true,
      hydrated: true,
    })
    vi.mocked(usePilotReady).mockReturnValue({ isReady: true, isLoading: false })
    vi.mocked(getLicenseStatus).mockResolvedValue({ utilization: { named_seats: { active: 1, max: 20 } } })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('asks for pending appeals within the sidecar list cap', async () => {
    const { root } = renderPage()
    await vi.waitFor(() => expect(getAppeals).toHaveBeenCalled())
    expect(vi.mocked(getAppeals).mock.calls[0][0].limit).toBeLessThanOrEqual(200)
    act(() => root.unmount())
  })

  it('shows nothing-needs-you when sources load clean', async () => {
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.textContent).toMatch(/Nothing needs you/i))
    act(() => root.unmount())
  })

  it('shows partial failure when licence query fails', async () => {
    vi.mocked(getLicenseStatus).mockRejectedValue(new Error('licence down'))
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.textContent).toMatch(/Could not check/i))
    act(() => root.unmount())
  })

  it('does not show First day when traffic exists even if pilot is not ready (F-095)', async () => {
    // Required by W3-C2: firstDay follows traffic, not pilot gates (licence/PC). The previous
    // assertion encoded the bug (First day whenever !pilot.isReady) and must change with the fix.
    vi.mocked(usePilotReady).mockReturnValue({ isReady: false, isLoading: false })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.textContent).toMatch(/Nothing needs you/i))
    expect(container.textContent).not.toMatch(/First day/i)
    act(() => root.unmount())
  })

  it('shows First day only when verdict and traffic counts are both zero', async () => {
    const { useVerdictCounts } = await import('./api/useVerdictCounts.js')
    const { useTrafficSummary } = await import('./api/useTrafficSummary.js')
    vi.mocked(useVerdictCounts).mockReturnValue({
      isPending: false,
      isError: false,
      isSuccess: true,
      data: { allow: 0, block: 0, rbi: 0 },
    })
    vi.mocked(useTrafficSummary).mockReturnValue({
      isPending: false,
      isError: false,
      isSuccess: true,
      data: { total_requests: 0, requests_per_hour: [] },
    })
    vi.mocked(usePilotReady).mockReturnValue({ isReady: true, isLoading: false })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.textContent).toMatch(/First day/i))
    act(() => root.unmount())
  })

  it('does not show First day when window totals are zero but lifetime traffic exists (F-095)', async () => {
    // Window charts stay window-scoped; First day must use since-install / lifetime totals.
    const { useVerdictCounts } = await import('./api/useVerdictCounts.js')
    const { useTrafficSummary } = await import('./api/useTrafficSummary.js')
    vi.mocked(useVerdictCounts).mockImplementation((opts = {}) => {
      if (opts.hours === 0) {
        return {
          isPending: false,
          isError: false,
          isSuccess: true,
          data: { allow: 40, block: 2, rbi: 0, window_hours: 0 },
        }
      }
      return {
        isPending: false,
        isError: false,
        isSuccess: true,
        data: { allow: 0, block: 0, rbi: 0 },
      }
    })
    vi.mocked(useTrafficSummary).mockImplementation((opts = {}) => {
      if (opts.hours === 0) {
        return {
          isPending: false,
          isError: false,
          isSuccess: true,
          data: { total_requests: 42, requests_per_hour: [], window_hours: 0 },
        }
      }
      return {
        isPending: false,
        isError: false,
        isSuccess: true,
        data: { total_requests: 0, requests_per_hour: [] },
      }
    })
    vi.mocked(usePilotReady).mockReturnValue({ isReady: true, isLoading: false })
    const { container, root } = renderPage()
    await vi.waitFor(() =>
      expect(container.textContent).toMatch(/First day on this appliance|Nothing needs you/i),
    )
    expect(container.textContent).not.toMatch(/First day on this appliance/i)
    expect(container.textContent).not.toMatch(/No traffic yet/i)
    act(() => root.unmount())
  })

  it('locks traffic for policy editor without audit', async () => {
    vi.mocked(useAuth).mockReturnValue({
      canAuditRead: false,
      canPolicyEdit: true,
      isAdmin: false,
      hydrated: true,
    })
    const { container, root } = renderPage()
    await act(async () => {})
    expect(container.textContent).toMatch(/auditor access/i)
    expect(healthDetailsOpts.current?.enabled).toBe(false)
    act(() => root.unmount())
  })

  it('uses manual refresh interval when preference is zero', async () => {
    renderPage()
    await vi.waitFor(() => {
      expect(systemHealthOpts.current?.refetchIntervalMs).toBe(false)
    })
    expect(verdictOpts.current?.refetchIntervalMs).toBe(false)
  })

  it('shows denied redirect banner for ?denied=1', async () => {
    const { container, root } = renderPage('/?denied=1')
    await vi.waitFor(() => expect(container.textContent).toMatch(/not allowed for your role/i))
    act(() => root.unmount())
  })

  it.each([
    ['admin', { canAuditRead: true, canPolicyEdit: true, isAdmin: true, hydrated: true }],
    ['auditor', { canAuditRead: true, canPolicyEdit: false, isAdmin: false, hydrated: true }],
  ])('"Gateway detail" opens the gateway drawer for the %s without crashing the console (F-092)', async (_role, auth) => {
    vi.mocked(useAuth).mockReturnValue(auth)
    const errors = []
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container, {
      onUncaughtError: (error) => errors.push(error),
      onCaughtError: (error) => errors.push(error),
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={['/']}>
            <Routes>
              <Route path="/" element={<OverviewPage />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    const detail = [...container.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Gateway detail')
    expect(detail).toBeTruthy()
    await act(async () => {
      detail.click()
    })
    expect(errors.map((e) => e.message)).toEqual([])
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain('Gateways')
    expect(container.textContent).toContain('Web path')
    act(() => root.unmount())
  })
})
