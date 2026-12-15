// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ActivityPage from './ActivityPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const mockItems = [
  {
    id: 'abc',
    timestamp: new Date().toISOString(),
    destination: 'example.com',
    action: 'allow',
    reason: 'whitelist',
    user_id: 'alice',
  },
]

vi.mock('@tanstack/react-query', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useQuery: () => ({
      data: { items: mockItems, has_more: false },
      isPending: false,
      isError: false,
      isSuccess: true,
    }),
  }
})

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    isHelpdesk: false,
    canAuditRead: true,
    isSocAnalyst: false,
    isAdmin: true,
    isSuperadmin: false,
  }),
}))

vi.mock('./WhyVerdictDrawer.jsx', () => ({
  WhyVerdictDrawer: () => null,
}))

function renderPage(search = '') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient()
  act(() => {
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
  return { container, cleanup: () => root.unmount() }
}

describe('ActivityPage', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('marks the active FilterChip with data-selected=true', () => {
    const { container, cleanup } = renderPage('?verdict=block')
    const selected = container.querySelector('[data-selected="true"]')
    expect(selected?.textContent).toMatch(/Block/i)
    cleanup()
  })

  it('exposes a keyboard button to open the why drawer from the site cell', () => {
    const { container, cleanup } = renderPage()
    const siteBtn = container.querySelector('tbody button')
    expect(siteBtn).toBeTruthy()
    expect(siteBtn?.textContent).toContain('example.com')
    cleanup()
  })
})
