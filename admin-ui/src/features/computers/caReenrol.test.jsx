// @vitest-environment happy-dom
// W2-PF11 / CTO ruling (23): after a CA switch, a PC whose last report shows it trusts the new CA
// neither as pinned nor as next is shown "Needs re-enrolment (the appliance CA changed)".
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ComputerDetailDrawer from './ComputerDetailDrawer.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { isCaReenrolNeeded } from './lib/fleetHealth.js'

vi.mock('@/shared/lib/api.js', () => ({ api: { post: vi.fn() } }))
vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: true, isAdmin: true, canPolicyEdit: true, canAuditRead: true }),
}))
vi.mock('./DownloadAgentButton.jsx', () => ({ default: () => <button type="button">Download agent</button> }))

const base = {
  device_id: 'dev-ca',
  hostname: 'PC-CA-01',
  status: 'active',
  proxy_ok: true,
  ca_trust: 'current',
  license_valid: true,
  last_heartbeat: new Date().toISOString(),
}

function render(row) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <ComputerDetailDrawer row={row} open locale="en-US" onClose={() => {}} />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return () => root.unmount()
}

describe('PC on the old appliance CA', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('reads the flag the appliance sets', () => {
    expect(isCaReenrolNeeded({ ca_reenrol_needed: true })).toBe(true)
    expect(isCaReenrolNeeded({ ca_reenrol_needed: false })).toBe(false)
    expect(isCaReenrolNeeded({})).toBe(false)
  })

  it('the drawer says it needs re-enrolment', () => {
    const cleanup = render({ ...base, ca_reenrol_needed: true })
    expect(document.body.textContent).toContain('Needs re-enrolment (the appliance CA changed)')
    cleanup()
  })

  it('a PC on the live CA does not', () => {
    const cleanup = render({ ...base, ca_reenrol_needed: false })
    expect(document.body.textContent).not.toContain('Needs re-enrolment')
    cleanup()
  })
})
