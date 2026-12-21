// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ComputerDetailDrawer from './ComputerDetailDrawer.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/shared/lib/api.js', () => ({
  api: { post: vi.fn() },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: false, isAdmin: true, canPolicyEdit: true, canAuditRead: true, roles: ['admin'] }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({
  default: () => <button type="button">Download agent</button>,
}))

// W7-LINUX R2: a Linux PC refuses what its agent cannot do yet ("network:unsupported_os", ...)
// instead of claiming it applied. The console showed nothing of it; the drawer must say
// "Not supported on this system yet" and name what.
const linuxRow = {
  device_id: 'dev-lnx',
  hostname: 'LNX-DEV-07',
  user: 'Sara K.',
  os: 'linux',
  agent_version: '1.5.0',
  status: 'active',
  proxy_ok: false,
  bypass_alert: true,
  ca_trust: 'stale',
  license_valid: true,
  last_heartbeat: new Date().toISOString(),
  telemetry: {
    os: 'linux',
    proxy_ok: false,
    refused: ['network:unsupported_os', 'dns:unsupported_os', 'ca:unsupported_os', 'software:chrome:unsigned'],
  },
}

function renderDrawer(row) {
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
}

describe('ComputerDetailDrawer: not supported on this system yet', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('says so and names each *:unsupported_os code the PC reported', () => {
    renderDrawer(linuxRow)
    const text = document.body.textContent || ''
    expect(text).toContain('Not supported on this system yet')
    expect(text).toContain('network:unsupported_os')
    expect(text).toContain('dns:unsupported_os')
    expect(text).toContain('ca:unsupported_os')
    expect(text).not.toContain('software:chrome:unsigned')
  })

  // W7-LINUX L7: every "<area>:unsupported_<reason>" in plain words with its code, and the
  // "<area>:error_<reason>" codes (should work, does not) apart.
  it('names every Linux reason in plain words, and the channel errors apart', () => {
    renderDrawer({
      ...linuxRow,
      telemetry: {
        os: 'linux',
        refused: [
          'dlp_clipboard:unsupported_wayland',
          'firewall:unsupported_no_nftables',
          'session:unsupported_tray_no_host',
          'dlp_print:error_cups_unreachable',
          'software:chrome:unsigned',
        ],
      },
    })
    const text = document.body.textContent || ''
    expect(text).toContain('Not supported on this system yet')
    for (const code of ['dlp_clipboard:unsupported_wayland', 'firewall:unsupported_no_nftables', 'session:unsupported_tray_no_host']) {
      expect(text).toContain(code)
    }
    expect(text).toMatch(/Wayland/)
    expect(text).toMatch(/nftables/)
    expect(text).toContain('Not working on this computer')
    expect(text).toContain('dlp_print:error_cups_unreachable')
    expect(text).not.toContain('software:chrome:unsigned')
  })

  it('says nothing of the kind for a PC that refused nothing for its OS', () => {
    renderDrawer({ ...linuxRow, telemetry: { os: 'windows', refused: ['software:chrome:unsigned'] } })
    expect(document.body.textContent || '').not.toContain('Not supported on this system yet')
    expect(document.body.textContent || '').not.toContain('Not working on this computer')
  })
})
