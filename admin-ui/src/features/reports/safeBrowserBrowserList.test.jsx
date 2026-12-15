/** @vitest-environment happy-dom */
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

describe('SafeBrowserPage browser list (P-t)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.restoreAllMocks()
  })

  it('lists only images from the status catalog (Firefox only)', async () => {
    vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue({
      available: true,
      engine: 'goblin',
      filtered: false,
      max_sessions: 2,
      active: 0,
      remaining: 2,
      default_duration_minutes: 30,
      images: [{ image_id: 'firefox', friendly_name: 'Firefox', name: 'firefox' }],
    })
    vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({ sessions: [] })
    const { container, cleanup, flush } = renderPage()
    await flush()
    await flush()
    const select = container.querySelector('#rbi-browser')
    expect(select).toBeTruthy()
    const values = [...select.querySelectorAll('option')].map((o) => o.value)
    expect(values).toEqual(['firefox'])
    expect(values).not.toContain('chrome')
    expect(values).not.toContain('brave')
    cleanup()
  })

  it('offers no hardcoded Chrome/Brave when the catalog is empty', async () => {
    vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue({
      available: true,
      engine: 'goblin',
      filtered: false,
      max_sessions: 2,
      active: 0,
      remaining: 2,
      images: [],
    })
    vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({ sessions: [] })
    const { container, cleanup, flush } = renderPage()
    await flush()
    await flush()
    const select = container.querySelector('#rbi-browser')
    const values = [...(select?.querySelectorAll('option') || [])].map((o) => o.value)
    expect(values).not.toContain('chrome')
    expect(values).not.toContain('brave')
    cleanup()
  })
})
