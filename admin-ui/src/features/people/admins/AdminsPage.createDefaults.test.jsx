// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    user: { username: 'root', roles: ['superadmin'], method: 'local' },
    isSuperadmin: true,
    isAdmin: true,
    hydrated: true,
  }),
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getAdminUsers: vi.fn(async () => ({ users: [] })),
  addAdminUser: vi.fn(),
  deleteAdminUser: vi.fn(),
}))

vi.mock('../lib/adminAccountsApi.js', () => ({
  resetAdminPassword: vi.fn(),
  resetAdminSecondStep: vi.fn(),
  setAdminDisabled: vi.fn(),
  setAdminRoles: vi.fn(),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => () => {},
}))

const { default: AdminsPage } = await import('./AdminsPage.jsx')

describe('AdminsPage create form (F-089 / P-f)', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    document.body.querySelectorAll('[role="dialog"]').forEach((el) => el.remove())
  })

  function renderPage() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <AdminsPage />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
  }

  it('opens add-admin as a side drawer with no role pre-ticked', async () => {
    renderPage()
    const addBtn = [...host.querySelectorAll('button')].find((b) =>
      /add|ajouter|إضافة|hinzufügen|añadir|adicionar|追加|添加/i.test(b.textContent || ''),
    )
    expect(addBtn).toBeTruthy()
    await act(async () => {
      addBtn.click()
    })

    const drawer = document.body.querySelector('.ksar-drawer') || host.querySelector('.ksar-drawer')
    expect(drawer, 'add form must open as a side drawer (P-f)').toBeTruthy()

    const roleBoxes = [...document.body.querySelectorAll('input[type="checkbox"]')].filter((el) => {
      const row = el.closest('label')
      return row && /auditor|admin|superadmin|policy_editor/i.test(row.textContent || '')
    })
    expect(roleBoxes.length).toBeGreaterThan(0)
    for (const box of roleBoxes) {
      expect(box.checked, `role ${box.closest('label')?.textContent} must not be pre-ticked`).toBe(false)
    }
  })
})
