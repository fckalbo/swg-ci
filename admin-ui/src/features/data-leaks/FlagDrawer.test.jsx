// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { FlagDrawer } from './FlagDrawer.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const t = i18n.getFixedT('en-US', 'dataleaks')

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useToast: () => vi.fn(),
  }
})

function renderDrawer(row) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ToastProvider>
            <FlagDrawer row={row} open onClose={() => {}} />
          </ToastProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => root.unmount() }
}

describe('FlagDrawer render', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows evidence-not-configured copy when no evidence_uri', () => {
    const { container, cleanup } = renderDrawer({
      timestamp: new Date().toISOString(),
      user_id: 'alex',
      device_id: 'pc-1',
      dest_host: 'example.com',
      case: { case_status: 'open' },
    })
    expect(document.body.textContent).toContain(t('evidenceNotConfigured'))
    cleanup()
  })
})
