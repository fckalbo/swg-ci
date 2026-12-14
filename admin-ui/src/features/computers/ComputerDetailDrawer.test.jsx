// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ComputerDetailDrawer, { DetailRow } from './ComputerDetailDrawer.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/shared/lib/api.js', () => ({
  api: { post: vi.fn() },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    isSuperadmin: false,
    isAdmin: true,
    canPolicyEdit: true,
    canAuditRead: true,
    roles: ['admin'],
  }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({
  default: () => <button type="button">Download agent</button>,
}))

const row = {
  device_id: 'dev-abc',
  hostname: 'PC-SAL-019',
  user: 'Mehdi Z.',
  upn: 'CORP\\mehdi.z',
  ad_computer_name: 'SAL-019.corp.local',
  os: 'Windows 11 Pro',
  client_ip: '10.0.6.19',
  agent_version: '1.4.2',
  status: 'active',
  proxy_ok: false,
  bypass_alert: true,
  ca_trust: 'current',
  license_valid: true,
  last_heartbeat: new Date().toISOString(),
}

function renderDrawer(props = {}) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <ComputerDetailDrawer row={row} open locale="en-US" onClose={() => {}} {...props} />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return {
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

describe('ComputerDetailDrawer', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('DetailRow renders label and value', () => {
    const wrap = document.createElement('div')
    const root = createRoot(wrap)
    act(() => {
      root.render(<DetailRow label="Address" value="10.0.6.19" />)
    })
    expect(wrap.textContent).toContain('Address')
    expect(wrap.textContent).toContain('10.0.6.19')
    root.unmount()
  })

  it('shows detail facts when open', () => {
    renderDrawer()
    const text = document.body.textContent || ''
    expect(text).toContain('PC-SAL-019')
    expect(text).toContain('Mehdi Z.')
    expect(text).toContain('SAL-019.corp.local')
    expect(text).toContain('10.0.6.19')
    expect(text).toContain('1.4.2')
    expect(text).toContain('How this PC reaches the web')
  })

  it('a proven proxy change still says "Off the path"', () => {
    renderDrawer()
    const text = document.body.textContent || ''
    expect(text).toContain('Off the path')
    expect(text).toContain('Someone changed the proxy settings on this PC')
  })

  it('a PC stuck on :8010 says it cannot reach port 8443, with both causes and what to do (F-082)', () => {
    const stuck = {
      ...row,
      hostname: 'PC-OLD-BUNDLE',
      protection_state: 'endpoint_only',
      bypass_alert: true,
      proxy_ok: false,
      control_plane_url_rejected: true,
      telemetry: { proxy_ok: false, bootstrap_only: true, control_plane_url_rejected: true },
      desired_state_ack: { bootstrap_only: true, proxy_ok: false },
    }
    renderDrawer({ row: stuck })
    const text = document.body.textContent || ''
    expect(text).toContain('Cannot reach the appliance on port 8443')
    expect(text).toMatch(/old agent bundle/i)
    expect(text).toMatch(/port 8443 is blocked/i)
    expect(text).toMatch(/download the agent again/i)
    expect(text).not.toContain('Someone changed the proxy settings')
    expect(text).not.toContain('Off the path')
    expect(text).not.toContain('Direct to data :80')
  })
})
