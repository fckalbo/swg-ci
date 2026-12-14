// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { RequireRole } from './RequireRole.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({
  auth: {
    hydrated: true,
    isAdmin: false,
    isSuperadmin: false,
    canPolicyEdit: false,
    canAuditRead: true,
    user: { roles: ['auditor'] },
  },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

async function visit(need, path = '/secret') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route element={<RequireRole need={need} />}>
            <Route path={path} element={<div data-testid="ok">secret page</div>} />
          </Route>
          <Route path="/" element={<div data-testid="home">home</div>} />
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

describe('RequireRole O08 (typed address to a page not allowed)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.auth = {
      hydrated: true,
      isAdmin: false,
      isSuperadmin: false,
      canPolicyEdit: false,
      canAuditRead: true,
      user: { roles: ['auditor'] },
    }
  })

  it('tells the auditor which role can open an admin page, instead of a silent redirect', async () => {
    const { container, cleanup } = await visit('admin', '/backup')
    const text = container.textContent || ''
    expect(text).toMatch(/Your role \(auditor\) cannot open/i)
    expect(text).toMatch(/Ask an admin/i)
    expect(container.querySelector('[data-testid="ok"]')).toBeNull()
    cleanup()
  })
})
