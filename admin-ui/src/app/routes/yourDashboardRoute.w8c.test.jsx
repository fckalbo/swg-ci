// @vitest-environment happy-dom
import { Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W8C-4 round 2, ruling 1: Your dashboard and the NOC wallboard have routes of their own. "/" switched to
 * Your dashboard only once features/dashboard/roleViewParity.test.js passed; every role view stays
 * reachable on /views and the NOC wallboard on /wallboard.
 */
// Round 4: /views and /wallboard are RequireRole-gated (overviewRoleGates.w8c.test.jsx); these routing
// checks run as an admin, who may open both.
vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ hydrated: true, isAuthenticated: true, user: { roles: ['admin'] }, ...flags(['admin']) }) }
})
vi.mock('@/features/role-views/RoleLandingPage.jsx', () => ({
  default: (props) => <div data-page="role-views" data-view={props.view || ''} />,
}))
vi.mock('@/features/dashboard/DashboardPage.jsx', () => ({
  default: () => <div data-page="your-dashboard" />,
}))
vi.mock('@/features/overview/OverviewPage.jsx', () => ({
  default: () => <div data-page="classic-overview" />,
}))

const { overviewRoutes } = await import('./overview.jsx')
const { overviewSection } = await import('../nav/overview.js')
const { visibleItems } = await import('../navConfig.js')
const { roleFlagsFromRoles } = await import('../consoleRoles.js')

afterEach(() => {
  document.body.innerHTML = ''
})

async function pageAt(path) {
  const m = await mountForTest(<Routes>{overviewRoutes}</Routes>, { path })
  // Lazy pages resolve on a later tick (slower when the whole suite loads modules at once).
  await vi.waitFor(() => expect(m.host.querySelector('[data-page]')).toBeTruthy(), { timeout: 5000 })
  await settle()
  const el = m.host.querySelector('[data-page]')
  const out = el ? { page: el.getAttribute('data-page'), view: el.getAttribute('data-view') } : null
  await m.unmount()
  return out
}

describe('Your dashboard route and the wallboard route', () => {
  it('"/" is Your dashboard (role-view parity reached)', async () => {
    expect((await pageAt('/'))?.page).toBe('your-dashboard')
  })

  it('/dashboard still opens Your dashboard (old links keep working)', async () => {
    expect((await pageAt('/dashboard'))?.page).toBe('your-dashboard')
  })

  it('/views keeps every role view reachable', async () => {
    expect(await pageAt('/views')).toEqual({ page: 'role-views', view: '' })
  })

  it('/wallboard opens the role views on the NOC view', async () => {
    expect(await pageAt('/wallboard')).toEqual({ page: 'role-views', view: 'noc' })
  })

  it('/overview (classic) is unchanged', async () => {
    expect((await pageAt('/overview'))?.page).toBe('classic-overview')
  })
})

describe('Overview nav entries follow the existing gates', () => {
  const ROLES = ['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk']
  // consoleW8: true — the W8 console switch on (nav/overview.js shows W8 entries only for true).
  const shown = (role) => visibleItems(overviewSection.items, { ...roleFlagsFromRoles([role]), roles: [role], consoleW8: true }).map((i) => i.to)

  it('keeps "/" (Your dashboard) first for every role and offers the role views where the role has one', () => {
    for (const role of ROLES) {
      const items = shown(role)
      expect(items[0], role).toBe('/')
      expect(items, role).not.toContain('/dashboard')
    }
    for (const role of ['superadmin', 'admin', 'auditor', 'soc_analyst', 'helpdesk']) expect(shown(role), role).toContain('/views')
    expect(shown('policy_editor')).not.toContain('/views')
  })

  it('offers the wallboard exactly where the role views offer the NOC view', () => {
    expect(shown('superadmin')).toContain('/wallboard')
    expect(shown('admin')).toContain('/wallboard')
    expect(shown('auditor')).toContain('/wallboard')
    for (const role of ['soc_analyst', 'helpdesk', 'policy_editor']) expect(shown(role), role).not.toContain('/wallboard')
  })

  it('offers nothing to a session without a console role', () => {
    expect(visibleItems(overviewSection.items, { ...roleFlagsFromRoles([]), roles: [], consoleW8: true }).map((i) => i.to)).toEqual(['/'])
  })
})
