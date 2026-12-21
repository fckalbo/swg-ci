// @vitest-environment happy-dom
/**
 * W4-R R4: soc must not mount auditor-gated shell panels (self-test, about, prefs). The bell is
 * console-gated and server-scoped since W8C-1 (GET /admin/notifications/inbox, notifications/routes.py:43), so soc
 * polls it.
 * One assertion group per panel; each cites the server gate the panel would hit.
 */
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { roleFlagsFromRoles } from './consoleRoles.js'
import { SHELL_SURFACE_SERVER } from './shellSurfaceAccess.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const here = dirname(fileURLToPath(import.meta.url))

const socFlags = roleFlagsFromRoles(['soc_analyst'])

const h = vi.hoisted(() => ({
  auth: {
    hydrated: true,
    isAuthenticated: true,
    isAdmin: false,
    isSuperadmin: false,
    canPolicyEdit: false,
    canAuditRead: false,
    canSocRead: true,
    isSocAnalyst: true,
    canSafeBrowserRead: true,
    canCaseAct: true,
    user: { username: 'soc', roles: ['soc_analyst'] },
  },
  apiGet: vi.fn(async () => ({ data: {} })),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => h.apiGet(...args),
    put: vi.fn(),
    post: vi.fn(),
  },
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getNotificationInbox: vi.fn(async () => {
    h.apiGet('/admin/notifications/inbox')
    return { counts: {}, items: [] }
  }),
  getLicenseStatus: vi.fn(async () => ({})),
  getMailStatus: vi.fn(async () => ({})),
  getAppeals: vi.fn(async () => ({ items: [] })),
}))

vi.mock('next-themes', () => ({
  useTheme: () => ({ theme: 'light', setTheme: vi.fn() }),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({
    ready: true,
    data: { edition: 'community', modules: {} },
    isError: false,
    isModuleOn: () => true,
    moduleState: () => 'on',
  }),
}))

function wrap(ui) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return (
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <MemoryRouter>{ui}</MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>
  )
}

async function render(ui) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(wrap(ui))
  })
  await act(async () => {
    await Promise.resolve()
  })
  return {
    container,
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

describe('soc_analyst shell panel honesty (W4-R R4)', () => {
  beforeEach(() => {
    h.apiGet.mockClear()
    h.auth = {
      hydrated: true,
      isAuthenticated: true,
      isAdmin: false,
      isSuperadmin: false,
      canPolicyEdit: false,
      canAuditRead: false,
      canSocRead: true,
      isSocAnalyst: true,
      canSafeBrowserRead: true,
      canCaseAct: true,
      user: { username: 'soc', roles: ['soc_analyst'] },
    }
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('notificationBell: polls the scoped inbox for soc (notifications/routes.py:43 console, W8C-1)', async () => {
    expect(SHELL_SURFACE_SERVER.notificationBell.admitsSoc).toBe(true)
    const { default: NotificationBell } = await import('@/features/system/alerts/NotificationBell.jsx')
    const { container, cleanup } = await render(<NotificationBell />)
    expect(container.querySelector('button')).toBeTruthy()
    expect(h.apiGet.mock.calls.map((c) => String(c[0]))).toEqual(
      expect.arrayContaining([expect.stringContaining('/admin/notifications/inbox')]),
    )
    cleanup()
  })

  it('healthSelfTest: HealthPage does not GET /admin/selftest/last for soc (selftest/routes.py:22)', async () => {
    expect(SHELL_SURFACE_SERVER.healthSelfTest.admitsSoc).toBe(false)
    // system-health is allowed; stub it so the page can render past loading.
    h.apiGet.mockImplementation(async (url) => {
      if (String(url).includes('system-health')) {
        return { data: { components: [], checked_at: null, models_ready: true } }
      }
      throw Object.assign(new Error('forbidden'), { response: { status: 403 } })
    })
    const { default: HealthPage } = await import('@/features/system/health/HealthPage.jsx')
    const { container, cleanup } = await render(<HealthPage />)
    const called = h.apiGet.mock.calls.map((c) => String(c[0]))
    expect(called.some((u) => u.includes('/admin/selftest/last'))).toBe(false)
    expect(called.some((u) => u.includes('/admin/audit/verify'))).toBe(false)
    expect(container.textContent || '').not.toMatch(/Insufficient permissions/i)
    cleanup()
  })

  it('overviewAbout: OverviewPage does not GET /admin/about for soc (licensing/routes.py:356)', async () => {
    expect(SHELL_SURFACE_SERVER.overviewAbout.admitsSoc).toBe(false)
    const overviewSrc = readFileSync(join(here, '../features/overview/OverviewPage.jsx'), 'utf8')
    // Must gate the about query from shell/overview access (not fire always).
    expect(overviewSrc).toMatch(/overviewAbout|shell\.overviewAbout|panels\.about/)
    h.apiGet.mockImplementation(async (url) => {
      if (String(url).includes('system-health')) {
        return { data: { components: [], edge_ready: true } }
      }
      if (String(url).includes('traffic-requests')) {
        return { data: { items: [] } }
      }
      throw Object.assign(new Error('forbidden'), { response: { status: 403 } })
    })
    const { default: OverviewPage } = await import('@/features/overview/OverviewPage.jsx')
    const { cleanup } = await render(<OverviewPage />)
    const called = h.apiGet.mock.calls.map((c) => String(c[0]))
    expect(called.some((u) => u.includes('/admin/about'))).toBe(false)
    cleanup()
  })

  it('preferences: ThemeSync reads GET /api/user/preferences for soc (user_prefs.py:92, require_role("console"))', async () => {
    expect(SHELL_SURFACE_SERVER.preferences.admitsSoc).toBe(true)
    const { ThemeSync } = await import('@/app/ThemeSync.jsx')
    const { cleanup } = await render(<ThemeSync />)
    const called = h.apiGet.mock.calls.map((c) => String(c[0]))
    expect(called.some((u) => u.includes('/api/user/preferences'))).toBe(true)
    cleanup()
  })

  it('keeps socFlags for wiring fixtures', () => {
    expect(socFlags.isSocAnalyst).toBe(true)
    expect(socFlags.canAuditRead).toBe(false)
  })
})
