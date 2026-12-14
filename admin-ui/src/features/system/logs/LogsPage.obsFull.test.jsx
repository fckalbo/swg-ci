// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: vi.fn(() => ({ isSuperadmin: true, isAdmin: true })),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: vi.fn(),
}))

vi.mock('@/shared/lib/logsApi.js', () => ({
  getLogServices: vi.fn(async () => ({ services: ['swg-sidecar-a'] })),
  getLokiStats: vi.fn(async () => {
    throw new Error('LOKI_URL unreachable')
  }),
  getLogAcknowledgments: vi.fn(async () => []),
  queryLogs: vi.fn(async () => ({ lines: [] })),
  acknowledgeLogs: vi.fn(),
  deleteLogsRange: vi.fn(),
  downloadLogsExport: vi.fn(),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => vi.fn(),
}))

import { useEdition } from '@/app/EditionContext.jsx'
import LogsPage from './LogsPage.jsx'

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <LogsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, root }
}

describe('LogsPage without obs_full (F-096)', () => {
  beforeEach(() => {
    vi.mocked(useEdition).mockReturnValue({
      ready: true,
      isModuleOn: (id) => id !== 'obs_full',
      data: { modules: { obs_full: false } },
    })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('says the log store is not part of this edition and disables download / mark reviewed', async () => {
    const { container, root } = renderPage()
    await vi.waitFor(() => expect(container.textContent).toMatch(/not part of this edition/i))
    expect(container.textContent).toMatch(/support bundle/i)
    const buttons = [...container.querySelectorAll('button')]
    const download = buttons.find((b) => /download/i.test(b.textContent || ''))
    const reviewed = buttons.find((b) => /mark reviewed/i.test(b.textContent || ''))
    expect(download?.disabled).toBe(true)
    expect(reviewed?.disabled).toBe(true)
    act(() => root.unmount())
  })
})
