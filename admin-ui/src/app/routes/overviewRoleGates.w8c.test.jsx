// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { overviewSection } from '@/app/nav/overview.js'
import { viewsForAuth } from '@/features/role-views/access.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

/**
 * W8C-4 round 4 (review P4): /views and /wallboard are wrapped in RequireRole with the same rule as
 * role-views/access.js viewsForAuth (any role view; the NOC view for /wallboard) and the nav
 * (nav/overview.js). A role refused there gets the refusal notice, not a silent remap to another
 * view (RoleLandingPage used to pick its default view) or the classic Overview.
 */
const h = vi.hoisted(() => ({ roles: ['admin'] }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({ hydrated: true, isAuthenticated: true, user: { roles: h.roles }, ...flags(h.roles) }),
  }
})
vi.mock('./lazy.jsx', () => ({
  lazyPage: () =>
    function RoutePageStub() {
      return <div data-testid="route-page" />
    },
}))

const { overviewRoutes } = await import('./overview.jsx')

async function visit(path, roles) {
  h.roles = roles
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <MemoryRouter initialEntries={[path]}>
        <Routes>{overviewRoutes}</Routes>
      </MemoryRouter>,
    )
  })
  return {
    page: Boolean(container.querySelector('[data-testid="route-page"]')),
    refused: Boolean(container.querySelector('[role="alert"]')),
    text: container.textContent || '',
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

afterEach(() => {
  document.body.innerHTML = ''
})

// Literal, from viewsForAuth: noc = auditor | admin; soc = soc_analyst | admin; technician = helpdesk.
const CASES = [
  ['/wallboard', ['superadmin', 'admin', 'auditor'], ['soc_analyst', 'helpdesk', 'policy_editor']],
  ['/views', ['superadmin', 'admin', 'auditor', 'soc_analyst', 'helpdesk'], ['policy_editor']],
]

describe('/views and /wallboard are role-gated like viewsForAuth (no silent remap)', () => {
  for (const [path, allowed, refused] of CASES) {
    for (const role of allowed) {
      it(`${path}: ${role} opens the page`, async () => {
        const r = await visit(path, [role])
        expect(r.page).toBe(true)
        expect(r.refused).toBe(false)
        r.cleanup()
      })
    }
    for (const role of refused) {
      it(`${path}: ${role} gets the refusal, not another view`, async () => {
        const r = await visit(path, [role])
        expect(r.page).toBe(false)
        expect(r.refused).toBe(true)
        expect(r.text).toMatch(/cannot open/i)
        r.cleanup()
      })
    }
  }

  it('route gate, nav item and viewsForAuth agree for every role and two-role mixes', async () => {
    const nav = Object.fromEntries(overviewSection.items.map((i) => [i.to, i.visible]))
    const sets = [
      ...['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk'].map((r) => [r]),
      ['policy_editor', 'helpdesk'],
      ['policy_editor', 'soc_analyst'],
      ['soc_analyst', 'helpdesk'],
      ['auditor', 'helpdesk'],
    ]
    for (const roles of sets) {
      const auth = { ...roleFlagsFromRoles(roles), roles, consoleW8: true }
      const views = viewsForAuth(auth)
      const want = { '/views': views.length > 0, '/wallboard': views.includes('noc') }
      for (const path of ['/views', '/wallboard']) {
        expect(nav[path](auth), `nav ${path} ${roles}`).toBe(want[path])
        const r = await visit(path, roles)
        expect(r.page, `route ${path} ${roles}`).toBe(want[path])
        expect(r.refused, `route ${path} ${roles}`).toBe(!want[path])
        r.cleanup()
      }
    }
  })
})
