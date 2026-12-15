// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import DataLeaksPage from './DataLeaksPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const {
  getDlpEvents,
  getDlpFingerprints,
  getDlpExceptions,
  getDlpQueueStatus,
  getDlpQueue,
  getDlpStats,
} = vi.hoisted(() => ({
  getDlpEvents: vi.fn(),
  getDlpFingerprints: vi.fn(),
  getDlpExceptions: vi.fn(),
  getDlpQueueStatus: vi.fn(),
  getDlpQueue: vi.fn(),
  getDlpStats: vi.fn(),
}))

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({
    isLoading: false,
    isError: false,
    error: null,
    isDlpEnabled: true,
  }),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    canPolicyEdit: false,
    isAdmin: false,
    isSocAnalyst: true,
    canAuditRead: false,
    canSocRead: true,
  }),
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getDlpEvents,
    getDlpFingerprints,
    getDlpExceptions,
    getDlpQueueStatus,
    getDlpQueue,
    getDlpStats,
  }
})

function renderPage(entry = '/data-leaks') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[entry]}>
            <Routes>
              <Route path="/data-leaks" element={<DataLeaksPage />} />
            </Routes>
          </MemoryRouter>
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

describe('DataLeaksPage soc_analyst', () => {
  beforeEach(() => {
    getDlpEvents.mockResolvedValue({ items: [], total: 0 })
    getDlpFingerprints.mockResolvedValue({ items: [] })
    getDlpExceptions.mockResolvedValue({ items: [] })
    getDlpQueueStatus.mockResolvedValue({})
    getDlpQueue.mockResolvedValue({ items: [] })
    getDlpStats.mockResolvedValue({})
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('opens for soc and shows no policy write actions', async () => {
    const { container, cleanup, flush } = renderPage()
    await flush()
    expect(container.textContent || '').toMatch(/[Dd]ata leak|[Ee]vent|[Qq]ueue/i)
    // Exception / rule create controls are canPolicyEdit-gated on the server.
    const buttons = [...container.querySelectorAll('button')].map((b) => (b.textContent || '').toLowerCase())
    expect(buttons.some((t) => t.includes('add') || t.includes('create') || t.includes('new'))).toBe(false)
    cleanup()
  })
})
