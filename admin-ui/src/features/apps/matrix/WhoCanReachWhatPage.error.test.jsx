// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import WhoCanReachWhatPage from './WhoCanReachWhatPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ isLoading: false, isShadowItEnabled: true }),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: true, isSuperadmin: false, isAdmin: true }),
}))

vi.mock('@/features/apps/hooks/useMatrixEditor.js', () => ({
  useMatrixEditor: () => ({
    pending: false,
    error: new Error('network'),
    groups: [],
    systems: [],
    draftEffects: new Map(),
    halfEnforced: true,
    pomeriumEnforced: true,
    cellEnforced: () => true,
    halfStatus: 'enforced',
    lastCompileAt: null,
    dirty: false,
    draftStats: { adds: 0, removes: 0, changes: 0 },
    toggleCell: vi.fn(),
    cancelDraft: vi.fn(),
    checkMut: { mutate: vi.fn(), isPending: false },
    applyMut: { mutate: vi.fn(), isPending: false },
    checkOpen: false,
    setCheckOpen: vi.fn(),
    checkSummary: null,
    checkUsedOverlay: false,
    applyOpen: false,
    setApplyOpen: vi.fn(),
    applyResult: null,
    setApplyResult: vi.fn(),
    counts: { groups: 0, systems: 0, grants: 0 },
  }),
}))

describe('WhoCanReachWhatPage error', () => {
  it('A12 explains gateways keep current rules', () => {
    const el = document.createElement('div')
    document.body.appendChild(el)
    const root = createRoot(el)
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <ToastProvider>
            <MemoryRouter>
              <WhoCanReachWhatPage />
            </MemoryRouter>
          </ToastProvider>
        </QueryClientProvider>,
      )
    })
    expect(el.textContent).toMatch(/Could not load|Impossible de charger|تعذر تحميل/i)
    expect(el.textContent).toMatch(/keep their current rules|gardent leurs règles|تحتفظ بقواعدها/i)
    root.unmount()
  })
})
