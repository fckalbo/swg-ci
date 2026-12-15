// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import LogsPage from './LogsPage.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    isSuperadmin: false,
    isAdmin: false,
    isSocAnalyst: true,
    canAuditRead: false,
    canSocRead: true,
  }),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({ isModuleOn: () => true, ready: true }),
}))

vi.mock('@/shared/lib/logsApi.js', () => ({
  getLogServices: vi.fn(async () => ({ services: ['sidecar'], obs_full: true })),
  queryLogs: vi.fn(async () => ({ lines: [] })),
  downloadLogsExport: vi.fn(),
  acknowledgeLogs: vi.fn(),
  getLogAcknowledgments: vi.fn(async () => ({ items: [] })),
  getLokiStats: vi.fn(async () => ({})),
  deleteLogsRange: vi.fn(),
}))

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <LogsPage />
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

describe('LogsPage soc_analyst', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows mark-reviewed and hides delete (server refuses delete for non-superadmin)', async () => {
    const { container, cleanup, flush } = renderPage()
    await flush()
    const text = container.textContent || ''
    expect(text).toMatch(/[Mm]ark|[Rr]eviewed|[Aa]cknowledge/)
    expect(text).not.toMatch(/[Dd]elete range|[Dd]elete logs/)
    cleanup()
  })
})
