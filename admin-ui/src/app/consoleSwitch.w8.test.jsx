// @vitest-environment happy-dom
import { act } from 'react'
import { Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W8 console switch, what the console shows (SWG_CONSOLE_W8, read from GET /api/user/console).
 *
 * Off (also: not known yet / unreadable) = the release line before W8C-4 (git: 1ef5ea50^):
 * "/" is the role landing (pages/Dashboard.jsx -> RoleLandingPage, which itself falls back to the classic
 * Overview for a role with no view), /overview is the classic Overview, Overview is one page in the rail,
 * the old NotificationBell, /alerts?item= shows the list, and /views and /wallboard (added by W8C-4) lead
 * to "/". Nothing off calls a W8-only route.
 * On = exactly today's W8 console.
 */
const h = vi.hoisted(() => ({
  roles: ['admin'],
  w8: { ready: true, on: false },
  calls: [],
  sidebarAccess: null,
}))

vi.mock('@/app/consoleW8.js', async (importOriginal) => ({
  ...(await importOriginal()),
  useConsoleW8: () => h.w8,
}))
vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({
      hydrated: true,
      isAuthenticated: true,
      user: { username: 'alice', roles: h.roles, method: 'local' },
      signOut: vi.fn(),
      secondStepEnrolled: false,
      mustAcknowledgeRecovery: false,
      ...flags(h.roles),
    }),
  }
})
vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({
    ready: true,
    isError: false,
    data: { edition: 'community', name: 'Amastan Community', layout: 'ha', max_users: 25, modules: { dlp: true } },
    isModuleOn: () => true,
    moduleState: () => 'on',
  }),
}))
vi.mock('next-themes', () => ({ useTheme: () => ({ theme: 'light', setTheme: vi.fn() }) }))

function record(method) {
  return vi.fn(async (url, arg) => {
    const u = String(url)
    h.calls.push(`${method} ${u}`)
    if (u === '/admin/notifications/inbox') return { data: { items: [], counts: {}, available: true } }
    if (u === '/admin/about') return { data: { version: '1.1.0' } }
    void arg
    return { data: {} }
  })
}
vi.mock('@/shared/lib/api.js', () => ({
  api: { get: record('GET'), post: record('POST'), put: record('PUT'), delete: record('DELETE') },
}))
vi.mock('@/app/SidebarNav.jsx', () => ({
  default: ({ access }) => {
    h.sidebarAccess = access
    return null
  },
}))
vi.mock('@/app/ShellSearch.jsx', () => ({ default: () => null }))
vi.mock('@/app/GatewaySyncStatus.jsx', () => ({ default: () => null }))
vi.mock('@/features/tasks/TasksButton.jsx', () => ({ default: () => null }))
vi.mock('@/components/LocaleSwitcher.jsx', () => ({ LocaleSwitcher: () => null, I18nSync: () => null }))
vi.mock('@/app/ThemeSync.jsx', () => ({ ThemeSync: () => null }))
vi.mock('@/components/BrandLogo.jsx', () => ({ BrandMark: () => null }))
vi.mock('@/features/auth/ChangePasswordDialog.jsx', () => ({ ChangePasswordDialog: () => null }))
vi.mock('@/features/auth/RegenerateRecoveryDialog.jsx', () => ({ RegenerateRecoveryDialog: () => null }))

// Load the lazy pages once up front so each route renders within the test that opened it.
await Promise.all([
  import('@/pages/Dashboard.jsx'),
  import('@/pages/YourDashboard.jsx'),
  import('@/pages/Wallboard.jsx'),
  import('@/features/overview/OverviewPage.jsx'),
])
const { overviewRoutes } = await import('./routes/overview.jsx')
const { overviewSection } = await import('./nav/overview.js')
const { visibleItems } = await import('./navConfig.js')
const { default: AppLayout } = await import('./AppLayout.jsx')
const { default: AlertsPage } = await import('@/features/system/alerts/AlertsPage.jsx')
const { default: AboutEditionPage } = await import('@/features/edition/AboutEditionPage.jsx')

const OFF = { ready: true, on: false }
const ON = { ready: true, on: true }
const PENDING = { ready: false, on: false }

/** Literal: the routes that exist only for the W8 console (sidecar test_w8_console_switch.py SWITCHED). */
const W8_ONLY = [
  /^\S+ \/api\/user\/dashboard(\/|$|\?)/,
  /^\S+ \/api\/admin\/dashboard\/defaults\//,
  /^\S+ \/api\/dashboard\/trends(\/|$)/,
  /^\S+ \/api\/dashboard\/top-subjects/,
  /^\S+ \/api\/dashboard\/subjects\//,
  /^GET \/admin\/notifications\/inbox\/[^/?]+$/,
]
const w8Calls = () => h.calls.filter((c) => W8_ONLY.some((re) => re.test(c)))

afterEach(() => {
  document.body.innerHTML = ''
  h.calls = []
  h.sidebarAccess = null
})

async function shellAt(path, roles, w8) {
  h.roles = roles
  h.w8 = w8
  const m = await mountForTest(
    <Routes>
      <Route element={<AppLayout />}>
        {overviewRoutes}
        <Route path="/alerts" element={<AlertsPage />} />
      </Route>
    </Routes>,
    { path },
  )
  await act(async () => {})
  await settle(6)
  // Lazy pages resolve on a later tick.
  await vi.waitFor(() => expect(m.host.querySelector('main, [data-testid]') || m.host.firstChild).toBeTruthy())
  await settle(6)
  return m
}

const text = (m) => m.host.textContent || ''

describe('nav: Overview is one page when off (pre-W8C-4), today\'s entries when on', () => {
  const ROLES = ['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk']
  const shown = (role, consoleW8) =>
    visibleItems(overviewSection.items, { ...roleFlagsFromRoles([role]), roles: [role], consoleW8 }).map((i) => i.to)

  it('consoleW8 omitted or not a boolean true: fail closed, no W8 entry (review P4)', () => {
    for (const role of ROLES) {
      expect(shown(role, undefined), `${role} omitted`).toEqual([])
      expect(shown(role, null), `${role} null`).toEqual([])
      expect(shown(role, 'true'), `${role} "true"`).toEqual([])
      expect(shown(role, 1), `${role} 1`).toEqual([])
    }
  })

  it('off: no Your dashboard, Role views or Wallboard entry for any role', () => {
    for (const role of ROLES) expect(shown(role, false), role).toEqual([])
  })

  it('on: the W8 entries, by the same gates as today', () => {
    expect(shown('superadmin', true)).toEqual(['/', '/views', '/wallboard'])
    expect(shown('admin', true)).toEqual(['/', '/views', '/wallboard'])
    expect(shown('auditor', true)).toEqual(['/', '/views', '/wallboard'])
    expect(shown('soc_analyst', true)).toEqual(['/', '/views'])
    expect(shown('helpdesk', true)).toEqual(['/', '/views'])
    expect(shown('policy_editor', true)).toEqual(['/'])
  })
})

describe('top bar: which bell, and what the rail is told', () => {
  for (const [name, w8, bell, flag] of [
    ['off', OFF, 'old', false],
    ['not known yet', PENDING, 'old', false],
    ['on', ON, 'console', true],
  ]) {
    it(`${name}: the ${bell} bell; the rail gets consoleW8=${flag}`, async () => {
      const m = await shellAt('/overview', ['admin'], w8)
      const consoleBell = Boolean(m.host.querySelector('[data-console-bell], [data-bell="console"]'))
      const oldBellButton = [...m.host.querySelectorAll('button')].some((b) => /notification|alert/i.test(b.getAttribute('aria-label') || ''))
      if (bell === 'console') expect(h.calls.some((c) => c === 'GET /admin/notifications/inbox/summary')).toBe(true)
      else expect(h.calls.some((c) => c === 'GET /admin/notifications/inbox/summary')).toBe(false)
      expect(consoleBell || oldBellButton).toBe(true)
      expect(h.sidebarAccess?.consoleW8).toBe(flag)
      await m.unmount()
    })
  }
})

describe('routes off / on / not known', () => {
  it('off: "/" is the role landing (pre-W8C-4 "/"), never Your dashboard', async () => {
    const m = await shellAt('/', ['admin'], OFF)
    await vi.waitFor(() => expect(m.host.querySelector('[data-testid^="role-view-"]')).toBeTruthy())
    expect(h.calls).not.toContain('GET /api/user/dashboard')
    expect(w8Calls()).toEqual([])
    await m.unmount()
  })

  it('on: "/" is Your dashboard (it reads the layout store)', async () => {
    const m = await shellAt('/', ['admin'], ON)
    await vi.waitFor(() => expect(h.calls).toContain('GET /api/user/dashboard'))
    await m.unmount()
  })

  it('not known yet: "/" waits, then (fail closed) is the role landing; no W8 read meanwhile', async () => {
    const m = await shellAt('/', ['admin'], PENDING)
    expect(m.host.querySelector('[data-testid^="role-view-"]')).toBeNull()
    expect(text(m)).toMatch(/loading/i)
    expect(w8Calls()).toEqual([])
    await m.unmount()
  })

  for (const path of ['/views', '/wallboard']) {
    it(`off: ${path} (added by W8C-4) leads to "/" (role landing), not a W8 page`, async () => {
      const m = await shellAt(path, ['admin'], OFF)
      await vi.waitFor(() => expect(m.host.querySelector('[data-testid^="role-view-"]')).toBeTruthy())
      expect(w8Calls()).toEqual([])
      await m.unmount()
    })
  }

  it('off: role gates are the pre-W8C-4 ones: policy_editor on "/" gets the classic Overview fallback', async () => {
    const m = await shellAt('/', ['policy_editor'], OFF)
    expect(m.host.querySelector('[data-testid^="role-view-"]')).toBeNull()
    expect(m.host.querySelector('[role="alert"]')).toBeNull()
    await m.unmount()
  })

  it('on: P4 gates hold (soc_analyst refused on /wallboard)', async () => {
    const m = await shellAt('/wallboard', ['soc_analyst'], ON)
    expect(text(m)).toMatch(/cannot open/i)
    await m.unmount()
  })

  it('off: /alerts?item= shows the list and never reads one alert by id', async () => {
    const m = await shellAt('/alerts?item=am%3Adisk', ['admin'], OFF)
    expect(m.host.querySelector('[data-alert-detail]')).toBeNull()
    expect(m.host.querySelector('[data-alert-item-missing]')).toBeNull()
    expect(h.calls.some((c) => c.startsWith('GET /admin/notifications/inbox/am'))).toBe(false)
    await m.unmount()
  })

  it('on: /alerts?item= reads that alert by id', async () => {
    const m = await shellAt('/alerts?item=am%3Adisk', ['admin'], ON)
    expect(h.calls).toContain('GET /admin/notifications/inbox/am%3Adisk')
    await m.unmount()
  })
})

describe('off: nothing calls a W8-only route (every role, every W8 entry point)', () => {
  for (const role of ['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk']) {
    it(`${role}`, async () => {
      for (const path of ['/', '/views', '/wallboard', '/overview', '/alerts?item=am%3Adisk', '/dashboard']) {
        const m = await shellAt(path, [role], OFF)
        await m.unmount()
      }
      expect(h.calls.length).toBeGreaterThan(0)
      expect(w8Calls()).toEqual([])
    })
  }

  it('the detector is not blind: on, the same walk calls W8 routes', async () => {
    for (const path of ['/', '/alerts?item=am%3Adisk']) {
      const m = await shellAt(path, ['admin'], ON)
      await m.unmount()
    }
    expect(w8Calls().length).toBeGreaterThan(0)
  })

  it('soc_analyst off: the risky-people tile is "not measured" and top-subjects is never read', async () => {
    const m = await shellAt('/', ['soc_analyst'], OFF)
    const tile = m.host.querySelector('[data-testid="role-tile-soc.riskyPeople"]')
    expect(tile?.getAttribute('data-not-measured')).toBe('1')
    expect(h.calls.some((c) => c.includes('/api/dashboard/top-subjects'))).toBe(false)
    await m.unmount()
  })

  it('soc_analyst on: the risky-people tile reads top-subjects (round 4 behaviour)', async () => {
    const m = await shellAt('/views', ['soc_analyst'], ON)
    expect(h.calls.some((c) => c.includes('/api/dashboard/top-subjects'))).toBe(true)
    await m.unmount()
  })
})

describe('About this edition says the state of Your console', () => {
  it.each([
    ['off', OFF, /Your console/, /Preview, off/],
    ['not known', PENDING, /Your console/, /Preview, off/],
    ['on', ON, /Your console/, /Preview, on/],
  ])('%s', async (_n, w8, label, value) => {
    h.roles = ['admin']
    h.w8 = w8
    const m = await mountForTest(<AboutEditionPage />)
    await settle(6)
    const row = m.host.querySelector('[data-testid="edition-console-w8"]')
    expect(row).toBeTruthy()
    expect(text(m)).toMatch(label)
    expect(row.textContent).toMatch(value)
    await m.unmount()
  })
})
