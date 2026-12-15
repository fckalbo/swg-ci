// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ActivityPage from './ActivityPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    canPolicyEdit: false,
    canAuditRead: false,
    canSocRead: true,
    isSocAnalyst: true,
    isAdmin: false,
  }),
}))

vi.mock('@tanstack/react-query', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useQuery: () => ({
      data: { items: [], has_more: false },
      isPending: false,
      isError: false,
      isSuccess: true,
    }),
  }
})

vi.mock('./WhyVerdictDrawer.jsx', () => ({
  WhyVerdictDrawer: () => null,
}))

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient()
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/activity']}>
            <ActivityPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => root.unmount() }
}

describe('ActivityPage soc_analyst', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('opens the investigate activity surface for soc', () => {
    const { container, cleanup } = renderPage()
    expect(container.querySelector('[data-testid="investigate-activity"]')).toBeTruthy()
    cleanup()
  })
})
