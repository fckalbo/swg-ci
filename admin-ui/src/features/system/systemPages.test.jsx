// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import EmailPage from './settings/EmailPage.jsx'
import RemoteAccessPage from './settings/RemoteAccessPage.jsx'
import LicencePage from './settings/LicencePage.jsx'
import BackupPage from './backup/BackupPage.jsx'
import HealthPage from './health/HealthPage.jsx'
import CertificatesPanels from './certificates/CertificatesPanels.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { certExpiryTone } from './lib/certExpiry.js'
import { isCertSwitchBlocked } from './lib/certTrust.js'
import { api } from '@/shared/lib/api.js'

const authState = {
  isAdmin: false,
  isSuperadmin: false,
  isAuditReader: true,
  // Auditor-class: Health self-test (GET /admin/selftest/last, selftest/routes.py:22) and audit trail (GET /admin/audit/verify, admin.py:1359) panels.
  canAuditRead: true,
  canPolicyEdit: false,
}

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => authState,
}))

vi.mock('@/features/overview/api/useSystemHealth.js', () => ({
  useSystemHealth: () => ({ data: { components: [] }, isPending: false, isError: false }),
}))

const signInOptions = { sso_enabled: false, sso_unknown: false }
vi.mock('@/shared/config/oidc.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    loadSignInOptions: async () => ({ ...signInOptions }),
  }
})

const idleMut = { isPending: false, isError: false, error: null, mutate: vi.fn(), mutateAsync: vi.fn() }

function renderUi(tree) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>{tree}</MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, cleanup: () => root.unmount() }
}

function renderPage(Component) {
  return renderUi(<Component />)
}

describe('System page gates', () => {
  beforeEach(() => {
    authState.isAdmin = false
    authState.isSuperadmin = false
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('Email denies non-admin', () => {
    const { container, cleanup } = renderPage(EmailPage)
    expect(container.textContent).toMatch(/not allowed|administrators/i)
    cleanup()
  })

  it('Remote access denies non-admin', () => {
    const { container, cleanup } = renderPage(RemoteAccessPage)
    expect(container.textContent).toMatch(/not allowed|administrators/i)
    cleanup()
  })

  it('Licence denies non-admin', () => {
    const { container, cleanup } = renderPage(LicencePage)
    expect(container.textContent).toMatch(/not allowed|admin role/i)
    cleanup()
  })
})

describe('certExpiry and trust switch', () => {
  it('legacy path: ok at 7 days; warn only once renewal is overdue; critical at 3', () => {
    // F-148: no 21-day warn band; align with auto-renew overdue floor.
    expect(certExpiryTone(7)).toBe('ok')
    expect(certExpiryTone(6)).toBe('warn')
    expect(certExpiryTone(3)).toBe('critical')
    expect(certExpiryTone(2)).toBe('critical')
  })

  it('switch disabled while stale > 0', () => {
    expect(isCertSwitchBlocked({ stale: 1, unknown: 0 })).toBe(true)
    expect(isCertSwitchBlocked({ stale: 0, unknown: 0 })).toBe(false)
  })
})

describe('CertificatesPanels switch control', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    authState.isSuperadmin = false
  })

  it('disables gateway switch when stale > 0', () => {
    // W10 A9 (B-124): the CA buttons are shown to a superadmin only.
    authState.isSuperadmin = true
    const statusQ = { isPending: false, data: { leaf: { days_left: 30 }, ca: {}, ca_rotation: { status: 'pending_confirm', subject_cn: 'Test CA' } } }
    const trustQ = { isPending: false, data: { endpoints: { stale: 2, unknown: 0, current: 5 } } }
    const { container, cleanup } = renderUi(
      <CertificatesPanels
        statusQ={statusQ}
        trustQ={trustQ}
        rotateLeaf={idleMut}
        startCa={idleMut}
        confirmCa={idleMut}
        abortCa={idleMut}
        onToast={vi.fn()}
      />,
    )
    const btn = [...container.querySelectorAll('button')].find((b) => /switch gateways/i.test(b.textContent || ''))
    expect(btn?.disabled).toBe(true)
    cleanup()
  })
})

describe('BackupPage restore', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    authState.isAdmin = false
    authState.isSuperadmin = false
  })

  it('posts /api/backup/restore with confirm:true', async () => {
    authState.isAdmin = true
    authState.isSuperadmin = true
    vi.spyOn(api, 'get').mockImplementation((url) => {
      if (url === '/api/backups') {
        return Promise.resolve({
          data: { backups: [{ filename: 'policy-2026.json', created_at: '2026-01-01T00:00:00Z' }] },
        })
      }
      return Promise.reject(new Error(`unexpected get ${url}`))
    })
    const post = vi.spyOn(api, 'post').mockResolvedValue({ data: { ok: true } })

    const { container, cleanup } = renderPage(BackupPage)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const restoreBtn = [...container.querySelectorAll('button')].find((b) => /restore/i.test(b.textContent || ''))
    expect(restoreBtn).toBeTruthy()
    act(() => restoreBtn?.click())
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80))
    })
    const confirmInput = document.body.querySelector('[role="alertdialog"] input, input[id$="-confirm"]')
    expect(confirmInput).toBeTruthy()
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      setter?.call(confirmInput, 'replace')
      confirmInput.dispatchEvent(new InputEvent('input', { bubbles: true }))
    })
    const confirmBtn = [...document.body.querySelectorAll('button')].find((b) =>
      /confirm restore|confirm|replace/i.test(b.textContent || ''),
    )
    expect(confirmBtn).toBeTruthy()
    expect(confirmBtn.disabled).toBe(false)
    act(() => confirmBtn?.click())
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const restoreCall = post.mock.calls.find((c) => c[0] === '/api/backup/restore')
    expect(restoreCall?.[1]).toEqual({ filename: 'policy-2026.json', confirm: true })
    cleanup()
  })
})

describe('Health self-test 404', () => {
  beforeEach(() => {
    signInOptions.sso_enabled = false
    signInOptions.sso_unknown = false
    vi.spyOn(api, 'get').mockRejectedValue({ response: { status: 404 } })
  })

  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('shows not available yet', async () => {
    const { container, cleanup } = renderPage(HealthPage)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(container.textContent).toMatch(/not available yet/i)
    cleanup()
  })

  it('shows SSO unknown warning when host switch is neither 0 nor 1', async () => {
    signInOptions.sso_unknown = true
    signInOptions.sso_enabled = false
    const { container, cleanup } = renderPage(HealthPage)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(container.textContent).toMatch(/unknown value.*treated as off/i)
    cleanup()
  })
})
