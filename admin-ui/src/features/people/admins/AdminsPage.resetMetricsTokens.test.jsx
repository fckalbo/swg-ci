// @vitest-environment happy-dom
// W9-2 ruling R1 (Q2): one revoke list, so resetting a password also stops that person's customer
// metrics feeds (metrics_read tokens). The reset dialog says how many, from
// GET /admin/metrics-export/owner-tokens/{username} (getOwnerMetricsTokens).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

// W9 rule: run with the W8 console switch off (the default) and once on.
const w8 = vi.hoisted(() => ({ on: false }))
vi.mock('@/app/consoleW8.js', async (importOriginal) => ({
  ...(await importOriginal()),
  useConsoleW8: () => ({ ready: true, on: w8.on }),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    user: { username: 'root', roles: ['superadmin'], method: 'local' },
    isSuperadmin: true,
    isAdmin: true,
    hydrated: true,
  }),
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getAdminUsers: vi.fn(async () => ({
    users: [
      { username: 'alice', roles: ['superadmin'], created_at: '2026-12-01T10:00:00Z' },
      { username: 'bob', roles: ['auditor'], created_at: '2026-12-01T10:00:00Z' },
    ],
  })),
  addAdminUser: vi.fn(),
  deleteAdminUser: vi.fn(),
}))

const owners = { alice: 2, bob: 0 }
vi.mock('../lib/adminAccountsApi.js', () => ({
  resetAdminPassword: vi.fn(),
  resetAdminSecondStep: vi.fn(),
  setAdminDisabled: vi.fn(),
  setAdminRoles: vi.fn(),
  getOwnerMetricsTokens: vi.fn(async (username) => ({ username, metrics_tokens: owners[username] ?? 0 })),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => () => {},
}))

const { default: AdminsPage } = await import('./AdminsPage.jsx')

const flush = async () => {
  for (let i = 0; i < 5; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe.each([false, true])('AdminsPage reset password names the metrics feeds that stop (W9-2 R1, Q2), W8 on=%s', (w8On) => {
  let host
  let root

  beforeEach(() => {
    w8.on = w8On
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    document.body.querySelectorAll('[role="alertdialog"]').forEach((el) => el.remove())
  })

  async function openReset(username) {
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
    await flush()
    const row = [...host.querySelectorAll('tr')].find((tr) => (tr.textContent || '').includes(username))
    expect(row, `no row for ${username}`).toBeTruthy()
    // The first action of a row is "reset password" (AdminsPage.jsx actions cell).
    const btn = row.querySelector('button')
    expect(btn).toBeTruthy()
    await act(async () => {
      btn.click()
    })
    await flush()
  }

  it('says how many metrics feeds stop for an owner who has some', async () => {
    await openReset('alice')
    const dialog = document.body.querySelector('[role="alertdialog"]')
    expect(dialog, 'reset dialog did not open').toBeTruthy()
    expect(dialog.textContent).toContain('alice')
    const note = document.body.querySelector('[data-testid="reset-metrics-tokens"]')
    expect(note, 'reset dialog must name the metrics tokens that stop').toBeTruthy()
    expect(note.textContent).toMatch(/\b2\b/)
  })

  it('says nothing about metrics feeds when the owner has none', async () => {
    await openReset('bob')
    const dialog = document.body.querySelector('[role="alertdialog"]')
    expect(dialog, 'reset dialog did not open').toBeTruthy()
    expect(dialog.textContent).toContain('bob')
    expect(document.body.querySelector('[data-testid="reset-metrics-tokens"]')).toBeNull()
  })
})
