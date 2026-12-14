// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import CloudAppsPage from './cloud/CloudAppsPage.jsx'
import WhoCanReachWhatPage from './matrix/WhoCanReachWhatPage.jsx'
import CloudRulesPage from './rules/CloudRulesPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ isLoading: false, isShadowItEnabled: true }),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: false, isSuperadmin: false, isAdmin: true }),
}))

const compileStatus = {
  data: {
    half_status: { casb: 'metadata_only', pomerium: 'enforced' },
    last_compile_at: '2026-11-09T14:12:00Z',
  },
  isPending: false,
  error: null,
}

const entitlementsBundle = {
  data: {
    groups: { local_groups: [{ group_id: 'g1', name: 'Finance' }] },
    systems: {
      outside: [{ id: 'o1', name: 'Dropbox', host: 'dropbox.com' }],
    },
    grants: {
      items: [
        {
          grant_id: 'gr1',
          group_ref: { kind: 'local', id: 'g1' },
          system_ref: { kind: 'casb_app', id: 'o1' },
          effect: 'block',
        },
      ],
    },
  },
  isPending: false,
  isError: false,
  error: null,
  dataUpdatedAt: 1,
}

const accessSystems = {
  data: {
    outside: [{ id: 'o1', name: 'Dropbox', host: 'dropbox.com' }],
  },
  isPending: false,
  error: null,
}

vi.mock('@/features/access/accessApi.js', () => ({
  useCompileStatus: () => compileStatus,
  useEntitlementsBundle: () => entitlementsBundle,
  useAccessSystems: () => accessSystems,
  useZtnaStatus: () => ({ data: { status: 'configured' }, isPending: false, error: null }),
  useInvalidateAccess: () => async () => {},
  createCasbAppRule: vi.fn(),
  deleteCasbAppRule: vi.fn(),
  checkPolicyDryRunWithOverlay: vi.fn(async () => ({})),
  deployPlan: vi.fn(async () => ({ status: 'ok' })),
  buildDraftOverlay: vi.fn(() => ({})),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url.includes('casb/status')) return { data: { ff_casb_enabled: false } }
      if (url.includes('casb/rules')) return { data: { items: [] } }
      if (url.includes('access-mode')) return { data: { mode: 'monitor', capability_on: true, source: 'default' } }
      if (url.includes('ai-safe')) return { data: { ff_casb_ai_safe: false, hosts: [] } }
      return { data: {} }
    }),
    put: vi.fn(),
    post: vi.fn(),
    delete: vi.fn(),
  },
}))

function render(ui) {
  const el = document.createElement('div')
  document.body.appendChild(el)
  const root = createRoot(el)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>{ui}</MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { el, root }
}

describe('App access pages', () => {
  beforeEach(() => {
    document.documentElement.classList.remove('dark')
  })

  it('A2 watch-only notice on cloud and matrix when casb half is metadata_only', () => {
    const cloud = render(<CloudAppsPage />)
    expect(cloud.el.textContent).toMatch(/Watch only/i)
    expect(cloud.el.textContent).toMatch(/Block · recorded only/i)
    cloud.root.unmount()
    const matrix = render(<WhoCanReachWhatPage />)
    expect(matrix.el.textContent).toMatch(/Watch only/i)
    expect(matrix.el.textContent).toMatch(/Cloud app rules/i)
    matrix.root.unmount()
  })

  it('A13 view-only notice when user cannot edit policy', () => {
    const { el, root } = render(<CloudAppsPage />)
    expect(el.textContent).toMatch(/View only|Policy editor/i)
    root.unmount()
  })

  it('CASB off shows empty rules state without endless skeleton', async () => {
    const { el, root } = render(<CloudRulesPage />)
    await vi.waitUntil(() => /not switched on/i.test(el.textContent || ''), {
      timeout: 3000,
      interval: 16,
    })
    expect(el.textContent).toMatch(/not switched on/i)
    expect(el.querySelector('[data-kind="skeleton"]')).toBeNull()
    root.unmount()
  })
})
