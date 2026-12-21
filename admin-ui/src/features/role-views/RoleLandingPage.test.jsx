// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: vi.fn(),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/api/user/preferences') return { data: { preferences: { dashboard_refresh_sec: 30 } } }
      if (url === '/api/dashboard/system-health') {
        return {
          data: {
            components: [
              { id: 'envoy_a', status: 'healthy', latency_ms: 12 },
              { id: 'envoy_b', status: 'healthy', latency_ms: 14 },
              { id: 'haproxy', status: 'healthy', latency_ms: 5 },
            ],
          },
        }
      }
      if (url.startsWith('/api/dashboard/traffic-summary')) return { data: { total_requests: 42 } }
      if (url === '/api/dashboard/runtime-errors') {
        return { data: { swg_unhandled_errors_total: {}, swg_redis_errors_total: 0 } }
      }
      if (url === '/api/v1/cases') {
        return { data: { items: [{ case_id: 'c1', status: 'open' }], count: 1 } }
      }
      if (String(url).startsWith('/api/dashboard/traffic-requests')) return { data: { items: [{ id: 1 }] } }
      return { data: {} }
    }),
  },
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getAppeals: vi.fn(async () => ({ appeals: [] })),
  getDirectorySyncStatus: vi.fn(async () => ({ in_progress: false, last_sync: '2026-12-15T12:00:00Z' })),
  getDlpStats: vi.fn(async () => ({
    violations_intercepted: 3,
    active_streaming_scans: 0,
    top_critical_trigger_rule: '—',
    window_hours: 24,
    tenant_id: 'global',
  })),
  getDnsBlockStatus: vi.fn(async () => ({ status: 'ok' })),
  getLicenseStatus: vi.fn(async () => ({ utilization: { named_seats: { active: 2, max: 10 } } })),
  getNotificationInbox: vi.fn(async () => ({ items: [], counts: { warning: 1 }, available: true })),
  getRbiStatus: vi.fn(async () => ({ active_sessions: 1, max_sessions: 4, available: true })),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({ ready: true, data: { layout: 'ha' }, isError: false, isModuleOn: () => true }),
}))

vi.mock('@/features/overview/OverviewPage.jsx', () => ({
  default: () => <div data-testid="classic-overview">classic overview</div>,
}))

import { useAuth } from '@/app/AuthContext.jsx'
import RoleLandingPage from './RoleLandingPage.jsx'

function renderPage(props = {}) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <RoleLandingPage {...props} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, root }
}

describe('RoleLandingPage (W4-VIEWS)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
    try {
      localStorage.clear()
    } catch {
      /* ignore */
    }
  })

  it('shows SOC tiles for soc_analyst and hides admin-only SIEM tile', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['soc_analyst'],
      isSocAnalyst: true,
      isAdmin: false,
      canAuditRead: false,
      canPolicyEdit: false,
      canSocRead: true,
    })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-soc"]')).toBeTruthy())
    expect(container.querySelector('[data-testid="role-tile-soc.cases"]')).toBeTruthy()
    expect(container.querySelector('[data-testid="role-tile-soc.siem"]')).toBeNull()
    expect(container.textContent).toMatch(/Early scaffolding|ébauche|أولية/i)
    act(() => root.unmount())
  })

  it('NOC wallboard uses large type, auto-refresh note, and no edit controls', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['auditor'],
      isSocAnalyst: false,
      isAdmin: false,
      canAuditRead: true,
      canPolicyEdit: false,
    })
    // Prefer noc via localStorage
    localStorage.setItem('amastan.roleView', 'noc')
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-noc"]')).toBeTruthy())
    const board = container.querySelector('[data-testid="role-view-noc"]')
    expect(board?.getAttribute('data-wallboard')).toBe('1')
    expect(container.querySelector('[data-testid="wallboard-refresh"]')).toBeTruthy()
    expect(container.querySelector('button[aria-label*="Refresh"]')).toBeNull()
    expect(container.querySelector('[data-testid="role-tile-noc.gateways"]')?.className).toMatch(/text-3xl|p-6/)
    act(() => root.unmount())
  })

  it('admin default is systems and can switch views', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['admin'],
      isSocAnalyst: false,
      isAdmin: true,
      canAuditRead: true,
      canPolicyEdit: true,
    })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-systems"]')).toBeTruthy())
    const radios = [...container.querySelectorAll('[role="radio"]')]
    expect(radios.length).toBeGreaterThan(1)
    const noc = radios.find((el) => el.textContent === 'NOC')
    expect(noc).toBeTruthy()
    act(() => {
      noc.click()
    })
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-noc"]')).toBeTruthy())
    act(() => root.unmount())
  })

  it('policy_editor alone falls back to classic Overview', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['policy_editor'],
      isSocAnalyst: false,
      isAdmin: false,
      canAuditRead: false,
      canPolicyEdit: true,
    })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="classic-overview"]')).toBeTruthy())
    act(() => root.unmount())
  })

  it('technician view appears for helpdesk and shows honesty tiles', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['helpdesk'],
      isHelpdesk: true,
      isSocAnalyst: false,
      isAdmin: false,
      canAuditRead: false,
      canPolicyEdit: false,
    })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-technician"]')).toBeTruthy())
    expect(container.querySelector('[data-testid="role-tile-technician.search"]')?.getAttribute('data-not-measured')).toBe(
      '1',
    )
    act(() => root.unmount())
  })

  it('marks not-measured tiles explicitly', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['soc_analyst'],
      isSocAnalyst: true,
      isAdmin: false,
      canAuditRead: false,
      canPolicyEdit: false,
      canSocRead: true,
    })
    const { container, root } = renderPage()
    // soc.alerts is measured since W8C-1 (scoped inbox); soc.phish stays an auditor-gated gap.
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-tile-soc.phish"]')).toBeTruthy())
    expect(container.querySelector('[data-testid="role-tile-soc.phish"]')?.getAttribute('data-not-measured')).toBe('1')
    expect(container.querySelector('[data-testid="role-tile-soc.alerts"]')?.getAttribute('data-not-measured')).not.toBe('1')
    expect(container.textContent).toMatch(/Not measured yet|Pas encore mesuré|غير مقيس/i)
    act(() => root.unmount())
  })

  it('keeps classic Overview reachable via /overview link for every role view', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['soc_analyst'],
      isSocAnalyst: true,
      isAdmin: false,
      canAuditRead: false,
      canPolicyEdit: false,
      canSocRead: true,
    })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-soc"]')).toBeTruthy())
    const link = container.querySelector('[data-testid="classic-overview-link"]')
    expect(link).toBeTruthy()
    expect(link?.getAttribute('href')).toBe('/overview')
    act(() => root.unmount())
  })
  it('W8C round 2: view="noc" (the /wallboard route) opens the NOC wallboard even when the stored view is another', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['admin'],
      isSocAnalyst: false,
      isAdmin: true,
      canAuditRead: true,
      canPolicyEdit: true,
    })
    localStorage.setItem('amastan.roleView', 'systems')
    const { container, root } = renderPage({ view: 'noc' })
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-noc"]')).toBeTruthy())
    expect(container.querySelector('[data-testid="role-view-noc"]').getAttribute('data-wallboard')).toBe('1')
    act(() => root.unmount())
  })
  it('W8C round 3: soc_analyst reads its own refresh preference (GET /api/user/preferences is console)', async () => {
    vi.mocked(useAuth).mockReturnValue({
      hydrated: true,
      roles: ['soc_analyst'],
      isSocAnalyst: true,
      isAdmin: false,
      canAuditRead: false,
      canPolicyEdit: false,
      canSocRead: true,
    })
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.querySelector('[data-testid="role-view-soc"]')).toBeTruthy())
    const { api } = await import('@/shared/lib/api.js')
    await vi.waitFor(() => expect(vi.mocked(api.get).mock.calls.some((c) => c[0] === '/api/user/preferences')).toBe(true))
    act(() => root.unmount())
  })
})
