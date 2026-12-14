// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({
  getPending: vi.fn(),
  acknowledge: vi.fn(),
  reissue: vi.fn(),
  signOut: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    signOut: hoisted.signOut,
    setMustAcknowledgeRecovery: vi.fn(),
  }),
}))

vi.mock('@/features/people/lib/adminAccountsApi.js', () => ({
  getPendingConsoleSecurityRecovery: (...a) => hoisted.getPending(...a),
  acknowledgeConsoleSecurityRecovery: (...a) => hoisted.acknowledge(...a),
  reissueConsoleSecurityRecovery: (...a) => hoisted.reissue(...a),
}))

const { MustAcknowledgeRecoveryGate } = await import('./MustAcknowledgeRecoveryGate.jsx')

describe('MustAcknowledgeRecoveryGate gate escape (F-152 P1)', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    hoisted.getPending.mockReset()
    hoisted.acknowledge.mockReset()
    hoisted.reissue.mockReset()
    hoisted.signOut.mockReset()
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  async function renderGate() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <MustAcknowledgeRecoveryGate />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
  }

  it('does not offer acknowledge when codes are missing — only reissue', async () => {
    hoisted.getPending.mockResolvedValue({ recovery_codes: [] })
    await renderGate()

    expect(host.querySelector('[data-testid="recovery-codes-once"]')).toBeNull()
    expect(host.querySelector('[data-testid="recovery-reissue"]')).toBeTruthy()
    // No acknowledge action on the empty/error path.
    const ackButtons = [...host.querySelectorAll('button')].filter((b) =>
      /acknowledge|continue|contin|متابعة|continuer/i.test(b.textContent || ''),
    )
    // Reissue submit may say continue-ish; acknowledge API must not be callable without codes.
    expect(hoisted.acknowledge).not.toHaveBeenCalled()
    // Clicking any primary empty-state action must not acknowledge.
    for (const btn of host.querySelectorAll('button')) {
      await act(async () => {
        btn.click()
      })
    }
    expect(hoisted.acknowledge).not.toHaveBeenCalled()
    void ackButtons
  })

  it('shows codes with saved checkbox when pending-recovery returns them', async () => {
    const codes = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH']
    hoisted.getPending.mockResolvedValue({ recovery_codes: codes })
    await renderGate()
    expect(host.querySelector('[data-testid="recovery-codes-once"]')).toBeTruthy()
    expect(host.textContent).toContain(codes[0])
    expect(host.querySelector('[data-testid="recovery-codes-saved"]')).toBeTruthy()
  })
})
