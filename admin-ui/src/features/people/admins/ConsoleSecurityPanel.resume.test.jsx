// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({
  getConsoleSecurity: vi.fn(),
  getPendingRecovery: vi.fn(),
  acknowledge: vi.fn(),
  beginEnrol: vi.fn(),
  putConsoleSecurity: vi.fn(),
  mustAck: true,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    user: { username: 'root', roles: ['superadmin'], method: 'local' },
    signOut: vi.fn(),
    mustAcknowledgeRecovery: hoisted.mustAck,
  }),
}))

vi.mock('../lib/adminAccountsApi.js', () => ({
  getConsoleSecurity: (...a) => hoisted.getConsoleSecurity(...a),
  getPendingConsoleSecurityRecovery: (...a) => hoisted.getPendingRecovery(...a),
  acknowledgeConsoleSecurityRecovery: (...a) => hoisted.acknowledge(...a),
  beginConsoleSecurityEnrolment: (...a) => hoisted.beginEnrol(...a),
  putConsoleSecurity: (...a) => hoisted.putConsoleSecurity(...a),
}))

const { ConsoleSecurityPanel } = await import('./ConsoleSecurityPanel.jsx')

const CODES = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH']

describe('ConsoleSecurityPanel must-acknowledge resume (F-152)', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    hoisted.mustAck = true
    hoisted.getConsoleSecurity.mockResolvedValue({ two_step_signin_enabled: true })
    hoisted.getPendingRecovery.mockResolvedValue({ recovery_codes: CODES, must_acknowledge: true })
    hoisted.acknowledge.mockResolvedValue({ status: 'acknowledged' })
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    vi.clearAllMocks()
  })

  it('reloads to the recovery-codes step when must_acknowledge_recovery is set', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ConsoleSecurityPanel />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    // Allow pending-recovery fetch to settle
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(hoisted.getPendingRecovery).toHaveBeenCalled()
    expect(host.querySelector('[data-testid="recovery-codes-once"]')).toBeTruthy()
    expect(host.textContent).toContain(CODES[0])
    // Must not dump the operator into a 403/error empty state
    expect(host.textContent).not.toMatch(/403|forbidden|finish saving/i)
  })
})
