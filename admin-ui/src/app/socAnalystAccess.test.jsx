// @vitest-environment happy-dom
/**
 * W4-R R3: soc_analyst opens Activity, Logs, Cases, Data leaks and Safe browser;
 * route guards and nav match; audit_reader surfaces stay closed.
 */
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { RequireRole } from './RequireRole.jsx'
import { NAV_SECTIONS, visibleItems } from './navConfig.js'
import { roleFlagsFromRoles } from './consoleRoles.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const socFlags = roleFlagsFromRoles(['soc_analyst'])

const h = vi.hoisted(() => ({
  auth: {
    hydrated: true,
    isAdmin: false,
    isSuperadmin: false,
    canPolicyEdit: false,
    canAuditRead: false,
    canSocRead: true,
    isSocAnalyst: true,
    canSafeBrowserRead: true,
    user: { roles: ['soc_analyst'] },
  },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

const socAccess = {
  ...socFlags,
  isModuleOn: () => true,
  moduleState: () => 'on',
}

async function visit(need, path = '/page') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route element={<RequireRole need={need} />}>
            <Route path={path} element={<div data-testid="ok">allowed</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )
  })
  return {
    container,
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

describe('soc_analyst console access (W4-R R3)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.auth = {
      hydrated: true,
      isAdmin: false,
      isSuperadmin: false,
      canPolicyEdit: false,
      canAuditRead: false,
      canSocRead: true,
      isSocAnalyst: true,
      canSafeBrowserRead: true,
      user: { roles: ['soc_analyst'] },
    }
  })

  it('AuthContext helpers treat soc as soc-read / safe-browser, not audit_reader', () => {
    expect(h.auth.canAuditRead).toBe(false)
    expect(h.auth.canSocRead).toBe(true)
    expect(h.auth.canSafeBrowserRead).toBe(true)
    expect(h.auth.isSocAnalyst).toBe(true)
    expect(h.auth.canPolicyEdit).toBe(false)
    expect(h.auth.isAdmin).toBe(false)
  })

  it('RequireRole allows soc_reader pages for soc', async () => {
    const { container, cleanup } = await visit('soc_reader', '/activity')
    expect(container.querySelector('[data-testid="ok"]')).toBeTruthy()
    cleanup()
  })

  it('RequireRole refuses audit_reader pages for soc', async () => {
    const { container, cleanup } = await visit('audit_reader', '/admin-changes')
    expect(container.querySelector('[data-testid="ok"]')).toBeNull()
    expect(container.textContent || '').toMatch(/cannot open/i)
    cleanup()
  })

  // need='auditor' shell pages (Settings, About). /alerts is console-gated since W8C-1 (scoped inbox).
  it.each(['/settings', '/about-edition'])('RequireRole refuses the auditor-gated shell page %s for soc', async (path) => {
    const { container, cleanup } = await visit('auditor', path)
    expect(container.querySelector('[data-testid="ok"]')).toBeNull()
    expect(container.textContent || '').toMatch(/cannot open/i)
    cleanup()
  })

  it('RequireRole allows admin_or_soc for Safe browser', async () => {
    const { container, cleanup } = await visit('admin_or_soc', '/investigate/safe-browser')
    expect(container.querySelector('[data-testid="ok"]')).toBeTruthy()
    cleanup()
  })

  it('RequireRole refuses admin-only pages for soc', async () => {
    const { container, cleanup } = await visit('admin', '/backup')
    expect(container.querySelector('[data-testid="ok"]')).toBeNull()
    expect(container.textContent || '').toMatch(/cannot open/i)
    cleanup()
  })

  it('nav shows Activity, Cases, Data leaks, Logs and Safe browser for soc', () => {
    const investigate = NAV_SECTIONS.find((s) => s.id === 'investigate')
    const system = NAV_SECTIONS.find((s) => s.id === 'system')
    const invPaths = visibleItems(investigate.items, socAccess).map((i) => i.to)
    const sysPaths = visibleItems(system.items, socAccess).map((i) => i.to)
    expect(invPaths).toEqual(
      expect.arrayContaining(['/activity', '/cases', '/data-leaks', '/investigate/safe-browser']),
    )
    expect(invPaths).not.toContain('/admin-changes')
    expect(invPaths).not.toContain('/investigate/unapproved-apps')
    expect(sysPaths).toContain('/logs')
  })
})
