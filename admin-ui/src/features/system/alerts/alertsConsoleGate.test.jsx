// @vitest-environment happy-dom
/**
 * W8C-1 scoped bell: GET /admin/notifications/inbox is require_role("console")
 * (sidecar/app/notifications/routes.py:43) and the server scopes rows per role
 * (notifications/scope.py categories_for). The console must agree with the server:
 * soc_analyst and helpdesk get the bell, the Alerts nav entry and /alerts (their scoped
 * open problems only); a role outside the console set gets none of them; acknowledge and
 * close stay admin-only (routes.py ack/close require_role("admin"), audited).
 */
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { NAV_SECTIONS, visibleItems } from '@/app/navConfig.js'
import { overviewPanelAccess, OVERVIEW_PANEL_SERVER } from '@/app/overviewPanelAccess.js'
import { shellSurfaceAccess, SHELL_SURFACE_SERVER } from '@/app/shellSurfaceAccess.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const OPEN_ITEMS = [
  { id: 'agent.silent', state: 'open', severity: 'warning', category: 'devices', title: 'PC silent', count: 1 },
  { id: 'auth.login_spray', state: 'acknowledged', severity: 'critical', category: 'security', title: 'Spray', count: 1 },
]

const h = vi.hoisted(() => ({
  auth: {},
  inboxCalls: 0,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => ({ data: {} })),
    put: vi.fn(async () => ({ data: {} })),
    post: vi.fn(async () => ({ data: {} })),
  },
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getNotificationInbox: vi.fn(async () => {
    h.inboxCalls += 1
    return { counts: { warning: 1 }, items: OPEN_ITEMS, available: true }
  }),
  acknowledgeNotification: vi.fn(async () => ({})),
  getNotifications: vi.fn(async () => ({})),
  getNotificationPreferences: vi.fn(async () => ({})),
  saveNotificationPreferences: vi.fn(async () => ({})),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({
    ready: true,
    data: { edition: 'business', modules: {} },
    isError: false,
    isModuleOn: () => true,
    moduleState: () => 'on',
  }),
}))

function authFor(roles) {
  return { hydrated: true, isAuthenticated: true, user: { username: 'u', roles }, ...roleFlagsFromRoles(roles) }
}

function navPaths(roles) {
  const access = { ...roleFlagsFromRoles(roles), isModuleOn: () => true, moduleState: () => 'on' }
  return NAV_SECTIONS.flatMap((s) => visibleItems(s.items, access, { advanced: true }).map((i) => i.to))
}

async function render(ui, path = '/') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  for (let i = 0; i < 5; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
  return {
    container,
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

/** Wait for the lazy /alerts page (or the role notice) to settle; fail closed after ~3 s. */
async function settle(container) {
  for (let i = 0; i < 300; i += 1) {
    const text = container.textContent || ''
    if (/cannot open/i.test(text) || text.includes('PC silent')) return
    await act(async () => {
      await new Promise((r) => setTimeout(r, 10))
    })
  }
}

async function renderAlertsRoute() {
  const { systemRoutes } = await import('@/app/routes/system.jsx')
  const out = await render(<Routes>{systemRoutes}</Routes>, '/alerts')
  await settle(out.container)
  return out
}

function buttonsText(container) {
  return [...container.querySelectorAll('button')].map((b) => (b.textContent || '').trim())
}

const ACK = () => i18n.t('notifications.acknowledge')
const CLOSE = () => i18n.t('notifications.closeWithReason')

beforeEach(() => {
  h.inboxCalls = 0
})

afterEach(() => {
  document.body.innerHTML = ''
})

describe('server gate metadata follows W8C-1 (console + server scope)', () => {
  it('bell, Alerts page and Overview inbox cite the console gate of GET /admin/notifications/inbox', () => {
    for (const meta of [SHELL_SURFACE_SERVER.notificationBell, SHELL_SURFACE_SERVER.alerts, OVERVIEW_PANEL_SERVER.inbox]) {
      expect(meta.route).toBe('GET /admin/notifications/inbox')
      expect(meta.gate).toBe('console')
      expect(meta.cite).toBe('sidecar/app/notifications/routes.py:43')
      expect(meta.admitsSoc).toBe(true)
    }
  })
})

describe.each([['soc_analyst'], ['helpdesk']])('%s sees the scoped alerts (W8C-1)', (role) => {
  beforeEach(() => {
    h.auth = authFor([role])
  })

  it('shell, Overview and nav offer the bell, the inbox and /alerts', () => {
    const flags = roleFlagsFromRoles([role])
    expect(shellSurfaceAccess(flags).notificationBell).toBe(true)
    expect(shellSurfaceAccess(flags).alerts).toBe(true)
    expect(overviewPanelAccess(flags).inbox).toBe(true)
    expect(navPaths([role])).toContain('/alerts')
  })

  it('the bell renders and polls the (server-scoped) inbox', async () => {
    const { default: NotificationBell } = await import('./NotificationBell.jsx')
    const { container, cleanup } = await render(<NotificationBell />)
    expect(container.querySelector('button')).toBeTruthy()
    expect(h.inboxCalls).toBeGreaterThan(0)
    cleanup()
  })

  it('/alerts opens on the open problems; acknowledge, close and the auditor-only tabs are not offered', async () => {
    const { container, cleanup } = await renderAlertsRoute()
    const text = container.textContent || ''
    expect(text).not.toMatch(/cannot open/i)
    expect(text).toContain('PC silent')
    const buttons = buttonsText(container)
    expect(buttons).not.toContain(ACK())
    expect(buttons).not.toContain(CLOSE())
    // How often (GET /admin/notifications/preferences) and Where they go (GET /admin/notifications)
    // stay require_role("auditor"): not offered to a role the server refuses.
    expect(text).not.toContain(i18n.t('alerts.tabs.how-often'))
    expect(text).not.toContain(i18n.t('alerts.tabs.where'))
    cleanup()
  })
})

describe('a role outside the console set sees no alerts surface', () => {
  beforeEach(() => {
    h.auth = authFor(['viewer'])
  })

  it('shell, Overview and nav offer nothing', () => {
    const flags = roleFlagsFromRoles(['viewer'])
    expect(shellSurfaceAccess(flags).notificationBell).toBe(false)
    expect(shellSurfaceAccess(flags).alerts).toBe(false)
    expect(overviewPanelAccess(flags).inbox).toBe(false)
    expect(navPaths(['viewer'])).not.toContain('/alerts')
  })

  it('the bell renders nothing and never polls the inbox', async () => {
    const { default: NotificationBell } = await import('./NotificationBell.jsx')
    const { container, cleanup } = await render(<NotificationBell />)
    expect(container.querySelector('button')).toBeNull()
    expect(h.inboxCalls).toBe(0)
    cleanup()
  })

  it('/alerts is refused with the role notice and never loads the inbox', async () => {
    const { container, cleanup } = await renderAlertsRoute()
    expect(container.textContent || '').toMatch(/cannot open/i)
    expect(h.inboxCalls).toBe(0)
    cleanup()
  })
})

describe('acknowledge and close stay admin-only', () => {
  it.each([['auditor'], ['policy_editor']])('%s reads the inbox but is not offered acknowledge or close', async (role) => {
    h.auth = authFor([role])
    const { container, cleanup } = await renderAlertsRoute()
    expect(container.textContent || '').toContain('PC silent')
    const buttons = buttonsText(container)
    expect(buttons).not.toContain(ACK())
    expect(buttons).not.toContain(CLOSE())
    cleanup()
  })

  it('admin is offered acknowledge and close (so the refusals above are not vacuous)', async () => {
    h.auth = authFor(['admin'])
    const { container, cleanup } = await renderAlertsRoute()
    const buttons = buttonsText(container)
    expect(buttons).toContain(ACK())
    expect(buttons).toContain(CLOSE())
    cleanup()
  })
})
