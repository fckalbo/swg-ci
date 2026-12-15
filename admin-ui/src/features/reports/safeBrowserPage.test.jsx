// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import SafeBrowserPage from './SafeBrowserPage.jsx'
import * as adminApi from '@/shared/lib/adminApi.js'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAdmin: true, canSafeBrowserRead: true }),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => vi.fn() }
})

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <SafeBrowserPage />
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

describe('SafeBrowserPage honesty copy', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.restoreAllMocks()
  })

  it('shows unfiltered isolation honesty when filtered is false', async () => {
    vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue({
      available: true,
      engine: 'goblin',
      filtered: false,
      max_sessions: 10,
      active: 1,
      remaining: 9,
      default_duration_minutes: 30,
    })
    vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({ sessions: [] })
    const { container, cleanup, flush } = renderPage()
    await flush()
    await flush()
    expect(container.textContent).toMatch(/does not filter or apply data-loss prevention/i)
    cleanup()
  })

  it('shows filtered honesty when filtered is true', async () => {
    vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue({
      available: true,
      engine: 'goblin',
      filtered: true,
      max_sessions: 10,
      active: 1,
      remaining: 9,
      default_duration_minutes: 30,
    })
    vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({ sessions: [] })
    const { container, cleanup, flush } = renderPage()
    await flush()
    await flush()
    expect(container.textContent).toMatch(/Content inside the session is filtered/i)
    cleanup()
  })

  it('renders active / max and remaining capacity', async () => {
    vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue({
      available: true,
      engine: 'goblin',
      filtered: false,
      max_sessions: 10,
      active: 7,
      remaining: 3,
      default_duration_minutes: 30,
    })
    vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({ sessions: [] })
    const { container, cleanup, flush } = renderPage()
    await flush()
    await flush()
    expect(container.textContent).toContain('7 / 10')
    cleanup()
  })
})