// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import SiemForwardingPage from './SiemForwardingPage.jsx'
import CaseWebhooksPage from './CaseWebhooksPage.jsx'
import UnapprovedAppsPage from './UnapprovedAppsPage.jsx'
import SafeBrowserPage from './SafeBrowserPage.jsx'

const toastFn = vi.fn()

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => toastFn }
})

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: true, isAdmin: true, canAuditRead: true }),
}))

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ isShadowItEnabled: false }),
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getShadowItLedger: vi.fn(),
  acceptShadowItRisk: vi.fn(),
  addToBlocklist: vi.fn(),
  addToWhitelist: vi.fn(),
  getRbiStatus: vi.fn().mockResolvedValue({
    available: true,
    engine: 'goblin',
    filtered: false,
    active: 20,
    remaining: 0,
    max_sessions: 20,
    default_duration_minutes: 30,
  }),
  getRbiSessions: vi.fn().mockResolvedValue({
    sessions: [
      {
        rbi_session_id: 'g1',
        engine: 'goblin',
        image_name: 'Firefox',
        purpose: 'admin',
        remaining_seconds: 120,
        connect_url: null,
      },
    ],
  }),
  createRbiSession: vi.fn(),
  destroyRbiSession: vi.fn(),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn((path) => {
      if (path === '/admin/integrations/log-export') {
        return Promise.resolve({
          data: {
            enabled: false,
            destination_type: 'none',
            format: 'json',
            circuit_state: 'closed',
          },
        })
      }
      if (path === '/api/v1/security/webhooks/status') {
        return Promise.resolve({
          data: {
            configured: true,
            status: 'active',
            url_masked: 'https://hooks.example/***cases',
            inbound: { status: 'stub', path: '/api/v1/integrations/soar/inbound' },
            deliveries: [],
          },
        })
      }
      return Promise.reject(new Error(`unexpected get ${path}`))
    }),
    put: vi.fn(),
    post: vi.fn(),
  },
}))

function render(el) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>{el}</MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return {
    container,
    cleanup: () => root.unmount(),
    async flush() {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 0))
      })
    },
  }
}

describe('reports Ksar pages', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('SIEM page shows honesty and no native adapter pickers', async () => {
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(container.textContent).toMatch(/does not replace a SIEM/i)
    expect(container.textContent).toMatch(/Splunk and Microsoft Sentinel connectors are not available/i)
    expect(container.textContent).not.toMatch(/Splunk</i)
    cleanup()
  })

  it('unapproved apps shows not-licensed state with Open licence action', async () => {
    const { container, cleanup, flush } = render(<UnapprovedAppsPage />)
    await flush()
    expect(container.textContent).toMatch(/Not in your licence/i)
    expect(container.textContent).toMatch(/Web filtering and the rest of the console keep working/i)
    expect(Array.from(container.querySelectorAll('button')).some((b) => /Open licence/i.test(b.textContent || ''))).toBe(
      true,
    )
    cleanup()
  })

  it('case webhooks shows masked URL from status', async () => {
    const { container, cleanup, flush } = render(<CaseWebhooksPage />)
    await flush()
    await flush()
    expect(container.textContent).toContain('https://hooks.example/***cases')
    expect(container.querySelector('[data-testid="inbound-status"]')?.textContent).toMatch(/stub/i)
    cleanup()
  })

  it('safe browser shows unknown overflow notice when API omits overflow_action', async () => {
    const { container, cleanup, flush } = render(<SafeBrowserPage />)
    await flush()
    await flush()
    expect(container.textContent).toMatch(/does not report what staff see/i)
    expect(container.textContent).not.toMatch(/busy page/i)
    cleanup()
  })

  it('safe browser opens end-session confirmation dialog', async () => {
    const { container, cleanup, flush } = render(<SafeBrowserPage />)
    await flush()
    await flush()
    const endBtn = Array.from(container.querySelectorAll('button')).find((b) => /End session/i.test(b.textContent || ''))
    expect(endBtn).toBeTruthy()
    await act(async () => {
      endBtn?.click()
    })
    expect(document.body.textContent).toMatch(/Everything in the isolated browser is destroyed immediately/i)
    cleanup()
  })
})
