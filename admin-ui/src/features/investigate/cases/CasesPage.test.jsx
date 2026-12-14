// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import CasesPage from './CasesPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

let mockResult = {
  data: { items: [], ff_correlator_enabled: false },
  isPending: false,
  isError: false,
  isSuccess: true,
  error: null,
}

vi.mock('@tanstack/react-query', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useQuery: () => mockResult,
  }
})

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient()
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <CasesPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, cleanup: () => root.unmount() }
}

describe('CasesPage', () => {
  let cleanup

  afterEach(() => {
    cleanup?.()
    cleanup = undefined
  })

  it('renders correlator-off Notice with body as children when linking is disabled', () => {
    mockResult = {
      data: { items: [], ff_correlator_enabled: false },
      isPending: false,
      isError: false,
      isSuccess: true,
      error: null,
    }
    const { container, cleanup: c } = renderPage()
    cleanup = c
    const banner = container.querySelector('[data-testid="cases-correlator-off"]')
    expect(banner).toBeTruthy()
    expect(banner?.textContent).toMatch(/FF_CORRELATOR_ENABLED/)
    expect(banner?.querySelector('p')?.textContent?.length).toBeGreaterThan(10)
  })

  it('does not show correlator banner when correlator is enabled', () => {
    mockResult = {
      data: { items: [{ case_id: '1', status: 'open' }], ff_correlator_enabled: true },
      isPending: false,
      isError: false,
      isSuccess: true,
      error: null,
    }
    const { container, cleanup: c } = renderPage()
    cleanup = c
    expect(container.querySelector('[data-testid="cases-correlator-off"]')).toBeNull()
  })

  it('shows error state without empty list when the request fails', () => {
    mockResult = {
      data: undefined,
      isPending: false,
      isError: true,
      isSuccess: false,
      error: new Error('network'),
    }
    const { container, cleanup: c } = renderPage()
    cleanup = c
    expect(container.querySelector('[data-kind="error"]')).toBeTruthy()
    expect(container.querySelector('[data-testid="cases-correlator-off"]')).toBeNull()
    expect(container.querySelector('[data-kind="empty"]')).toBeNull()
  })
})
