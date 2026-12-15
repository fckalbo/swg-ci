// @vitest-environment happy-dom
// W4-CA round 6: Certificates page shows interception CA status; legacy uses the exact message.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import CertificatesPanels from './CertificatesPanels.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isAdmin: true, isSuperadmin: true }) }))

const LEGACY_MSG =
  'Interception CA shared with appliance CA (legacy) — split through the CA transition'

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

describe('CertificatesPanels interception CA line (W4-CA)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows the exact legacy shared interception message', () => {
    const { container, root } = renderPanels({
      leaf: { days_left: 60, not_after: '2027-03-01T00:00:00Z', fingerprint_sha256: 'ab'.repeat(32) },
      ca: { not_after: '2030-01-15T00:00:00Z', subject_cn: 'Amastan Appliance CA' },
      ca_rotation: {},
      interception_ca: {
        state: 'legacy_shared',
        legacy_shared: true,
        split: false,
        subject_cn: 'Amastan Appliance CA',
        not_after: '2030-01-15T00:00:00Z',
        message: LEGACY_MSG,
      },
    })
    const line = container.querySelector('[data-testid="interception-ca-status"]')
    expect(line).toBeTruthy()
    expect(line?.textContent).toBe(LEGACY_MSG)
    act(() => root.unmount())
  })
})
