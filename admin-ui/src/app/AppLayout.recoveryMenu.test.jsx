// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({
  secondStepEnrolled: false,
  method: 'local',
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    user: { username: 'alice', roles: ['admin'], method: hoisted.method },
    signOut: vi.fn(),
    isSuperadmin: false,
    canPolicyEdit: true,
    isAdmin: true,
    canAuditRead: true,
    secondStepEnrolled: hoisted.secondStepEnrolled,
    mustAcknowledgeRecovery: false,
  }),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({
    ready: true,
    isModuleOn: () => true,
    moduleState: () => 'on',
  }),
}))

vi.mock('next-themes', () => ({
  useTheme: () => ({ theme: 'light', setTheme: vi.fn() }),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => ({ data: {} })),
    put: vi.fn(async () => ({ data: {} })),
  },
}))

vi.mock('@/app/SidebarNav.jsx', () => ({
  default: () => <nav data-testid="side-nav">nav</nav>,
}))

vi.mock('@/app/ShellSearch.jsx', () => ({ default: () => null }))
vi.mock('@/app/GatewaySyncStatus.jsx', () => ({ default: () => null }))
vi.mock('@/features/system/alerts/NotificationBell.jsx', () => ({ default: () => null }))
vi.mock('@/components/LocaleSwitcher.jsx', () => ({
  LocaleSwitcher: () => null,
  I18nSync: () => null,
}))
vi.mock('@/app/ThemeSync.jsx', () => ({ ThemeSync: () => null }))
vi.mock('@/components/BrandLogo.jsx', () => ({ BrandMark: () => null }))
vi.mock('@/features/auth/ChangePasswordDialog.jsx', () => ({
  ChangePasswordDialog: () => null,
}))
vi.mock('@/features/auth/RegenerateRecoveryDialog.jsx', () => ({
  RegenerateRecoveryDialog: () => null,
}))

const { default: AppLayout } = await import('./AppLayout.jsx')

describe('AppLayout replace-recovery menu (F-154)', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    hoisted.secondStepEnrolled = false
    hoisted.method = 'local'
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  function renderLayout() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={['/']}>
            <Routes>
              <Route element={<AppLayout />}>
                <Route path="/" element={<div>home</div>} />
              </Route>
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
  }

  it('hides "Create new recovery codes" when two-step is not enrolled', async () => {
    renderLayout()
    const menuBtn = host.querySelector('[aria-label]')
    const userMenu = [...host.querySelectorAll('button')].find((b) =>
      /user menu|account|menu|قائمة|compte/i.test(b.getAttribute('aria-label') || ''),
    )
    expect(userMenu || menuBtn).toBeTruthy()
    await act(async () => {
      ;(userMenu || menuBtn).click()
    })
    expect(host.textContent).not.toMatch(/create new recovery codes|nouveaux codes|رموز استرداد جديدة/i)
  })

  it('hides "Create new recovery codes" when auth-check omitted the field (fail closed)', async () => {
    hoisted.secondStepEnrolled = null
    renderLayout()
    const userMenu = [...host.querySelectorAll('button')].find((b) =>
      /user menu|account|menu|قائمة|compte/i.test(b.getAttribute('aria-label') || ''),
    )
    await act(async () => {
      userMenu.click()
    })
    expect(host.textContent).not.toMatch(/create new recovery codes|nouveaux codes|رموز استرداد جديدة/i)
  })

  it('shows "Create new recovery codes" for enrolled local accounts', async () => {
    hoisted.secondStepEnrolled = true
    renderLayout()
    const userMenu = [...host.querySelectorAll('button')].find((b) =>
      /user menu|account|menu|قائمة|compte/i.test(b.getAttribute('aria-label') || ''),
    )
    await act(async () => {
      userMenu.click()
    })
    expect(host.textContent).toMatch(/create new recovery codes|nouveaux codes|رموز استرداد|Wiederherstellung|recuperación|recuperação|リカバリー|恢复/i)
  })
})
