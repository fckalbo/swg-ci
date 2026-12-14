// @vitest-environment happy-dom
// F-090 both-ways: expiry dates render when present; renewal-failure copy only when renewal failed.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import CertificatesPanels from './CertificatesPanels.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isAdmin: true, isSuperadmin: true }) }))

const idleMut = { isPending: false, isError: false, error: null, mutate: vi.fn(), mutateAsync: vi.fn() }

function renderPanels(statusData) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const statusQ = { isPending: false, isError: false, data: statusData }
  const trustQ = {
    isPending: false,
    isError: false,
    data: { endpoints: { stale: 0, unknown: 0, current: 2 } },
  }
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <CertificatesPanels
              statusQ={statusQ}
              trustQ={trustQ}
              rotateLeaf={idleMut}
              startCa={idleMut}
              confirmCa={idleMut}
              abortCa={idleMut}
              onToast={vi.fn()}
            />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root }
}

describe('CertificatesPanels expiry and renewal honesty (F-090)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('renders leaf and CA not_after dates when present (firing / present path)', () => {
    const { container, root } = renderPanels({
      leaf: {
        days_left: 30,
        not_after: '2027-06-01T00:00:00Z',
        fingerprint_sha256: 'ab'.repeat(32),
      },
      ca: { not_after: '2030-01-15T00:00:00Z' },
      ca_rotation: {},
    })
    expect(container.querySelector('[data-testid="leaf-not-after"]')?.textContent).toMatch(/2027-06-01/)
    expect(container.querySelector('[data-testid="ca-not-after"]')?.textContent).toMatch(/2030-01-15/)
    act(() => root.unmount())
  })

  it('shows renewal failure copy only when renewal failed', () => {
    const { container, root } = renderPanels({
      leaf: {
        days_left: 5,
        not_after: '2026-12-01T00:00:00Z',
        renewal_failed: true,
        fingerprint_sha256: 'cd'.repeat(32),
      },
      ca: { not_after: '2030-01-15T00:00:00Z' },
      ca_rotation: {},
    })
    expect(container.textContent).toMatch(/Renewal failure reason not available/i)
    act(() => root.unmount())
  })

  it('omits renewal failure copy when renewal is healthy (quiet path)', () => {
    const { container, root } = renderPanels({
      leaf: {
        days_left: 60,
        not_after: '2027-03-01T00:00:00Z',
        renewal_failed: false,
        fingerprint_sha256: 'ef'.repeat(32),
      },
      ca: { not_after: '2030-01-15T00:00:00Z' },
      ca_rotation: {},
    })
    expect(container.textContent).not.toMatch(/Renewal failure reason not available/i)
    expect(container.querySelector('[data-testid="leaf-not-after"]')).toBeTruthy()
    act(() => root.unmount())
  })
})
