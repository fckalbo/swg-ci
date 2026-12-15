// @vitest-environment happy-dom
/**
 * W2-PF10 (persona Samira, finding 20): the site search works with the default filters, and the page shows
 * exactly the rows the server returned (the same ones the CSV export holds).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { api } from '@/shared/lib/api.js'
import ActivityPage from './ActivityPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/shared/lib/api.js', () => ({ api: { get: vi.fn() } }))
vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    isHelpdesk: false,
    canAuditRead: true,
    isSocAnalyst: false,
    isAdmin: true,
    isSuperadmin: false,
  }),
}))
vi.mock('./WhyVerdictDrawer.jsx', () => ({ WhyVerdictDrawer: () => null }))

const row = (id, destination, url, extra = {}) => ({
  id,
  timestamp: new Date().toISOString(),
  destination,
  url,
  action: 'allow',
  verdict: 'allow',
  client_ip: '10.0.3.2',
  decided_by: 'l2_cache',
  ...extra,
})

async function renderPage(search) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[`/activity${search}`]}>
            <ActivityPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await vi.waitFor(() => expect(container.querySelector('tbody')).toBeTruthy())
  return { container, cleanup: () => act(() => root.unmount()) }
}

describe('ActivityPage search (W2-PF10, finding 20)', () => {
  beforeEach(() => {
    api.get.mockReset()
  })
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('sends the search with the default filters and shows every match, noise-looking or not', async () => {
    api.get.mockResolvedValue({
      data: {
        items: [
          row('1', 'example.com', 'http://example.com'),
          row('2', 'a.b.cdn.example.com', 'http://a.b.cdn.example.com/x.js'),
        ],
        has_more: false,
        total: 2,
        noise_filter: 'off_for_search',
      },
    })
    const { container, cleanup } = await renderPage('?q=example.com')
    const url = String(api.get.mock.calls[0][0])
    expect(url).toContain('search=example.com')
    expect(url).toContain('exclude_noise=true')
    const sites = [...container.querySelectorAll('tbody tr')].map((tr) => tr.textContent)
    expect(sites).toHaveLength(2)
    expect(sites.join(' ')).toContain('a.b.cdn.example.com')
    expect(container.textContent).toMatch(/search shows every matching row/i)
    expect(container.textContent).not.toMatch(/background noise hidden/i)
    cleanup()
  })

  it('shows exactly the rows the server returned without a search (no second, local noise filter)', async () => {
    api.get.mockResolvedValue({
      data: {
        items: [row('1', 'example.com', 'http://example.com'), row('3', 'a.b.cdn.example.com', 'http://a.b.cdn.example.com/')],
        has_more: false,
        total: 2,
        noise_filter: 'applied',
      },
    })
    const { container, cleanup } = await renderPage('')
    expect(container.querySelectorAll('tbody tr')).toHaveLength(2)
    expect(container.textContent).toMatch(/background noise hidden/i)
    expect(container.textContent).not.toMatch(/search shows every matching row/i)
    cleanup()
  })
})
