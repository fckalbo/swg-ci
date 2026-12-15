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

const h = vi.hoisted(() => ({
  auth: { isAdmin: false, isSocAnalyst: true, canSafeBrowserRead: true },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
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

describe('SafeBrowserPage soc_analyst (history only)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.restoreAllMocks()
    h.auth = { isAdmin: false, isSocAnalyst: true, canSafeBrowserRead: true }
  })

  it('shows session history without launch/end write controls', async () => {
    vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue({
      available: true,
      filtered: false,
      active_sessions: 0,
      max_sessions: 2,
      remaining: 2,
      default_duration_minutes: 30,
      images: [{ friendly_name: 'firefox', image_id: 'ff' }],
    })
    vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({
      sessions: [
        {
          kasm_id: 'k1',
          purpose: 'admin',
          target_url: 'https://example.test',
          remaining_seconds: 60,
          image_name: 'firefox',
        },
      ],
    })
    const { container, cleanup, flush } = renderPage()
    await flush()
    const text = container.textContent || ''
    expect(text).toMatch(/example\.test|firefox|Session/i)
    // Launch form and end-session are admin write controls the server refuses for soc.
    expect(container.querySelector('#rbi-url')).toBeNull()
    expect(container.querySelector('button')?.textContent || '').not.toMatch(/End|Launch/i)
    const buttons = [...container.querySelectorAll('button')].map((b) => b.textContent || '')
    expect(buttons.some((t) => /launch/i.test(t))).toBe(false)
    expect(buttons.some((t) => /end/i.test(t))).toBe(false)
    cleanup()
  })
})
