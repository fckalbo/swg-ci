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

describe('ComputerDetailDrawer: refused orders (AG-07)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('says the agent needs an update and lists what it refused', () => {
    const refusing = {
      ...row,
      proxy_ok: false,
      bypass_alert: true,
      protection_state: 'endpoint_only',
      appliance_pin: 'missing',
      needs_agent_update: true,
      refused: ['network:pin_lost', 'ca:unsigned'],
    }
    const { cleanup } = renderDrawer({ row: refusing })
    const text = document.body.textContent || ''
    expect(text).toContain('Needs agent update')
    expect(text).toContain('network:pin_lost')
    expect(text).toContain('ca:unsigned')
    expect(text).not.toContain('Off the path')
    expect(text).not.toContain('Someone changed the proxy settings')
    cleanup()
  })

  it('shows the signed-in user the agent reported', () => {
    const { cleanup } = renderDrawer({ row: { ...row, user: 'CORP\\amina', upn: undefined } })
    expect(document.body.textContent).toContain('CORP\\amina')
    cleanup()
  })
})

describe('ComputerDetailDrawer: no client gateway (round 2)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('says in plain words that the appliance has no gateway for PCs', () => {
    const nogw = { ...row, proxy_ok: true, bypass_alert: true, protection_state: 'endpoint_only', no_gateway: true, desired_proxy_mode: 'none' }
    const { cleanup } = renderDrawer({ row: nogw })
    const text = document.body.textContent || ''
    expect(text).toContain('Off the path')
    expect(text).toContain('no gateway address for PCs')
    expect(text).not.toContain('Someone changed the proxy settings')
    cleanup()
  })
})

describe('ComputerDetailDrawer: reported user, not a verified sign-in (round 3, review P2)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('labels the agent-reported Windows account honestly', () => {
    const { cleanup } = renderDrawer({ row: { ...row, user: 'CORP\\amina' } })
    const text = document.body.textContent || ''
    expect(text).toContain('Reported user')
    expect(text).toContain("the Windows account this PC's agent reports, not a verified sign-in")
    expect(text).not.toContain('Signed in')
    cleanup()
  })
})

describe('computers copy: no "signed in" claim for the agent-reported user (round 3)', () => {
  it('column, drawer and search say "reported user" in en, fr and ar', async () => {
    const i18n = (await import('@/i18n/index.js')).default
    for (const lng of ['en-US', 'fr-FR', 'ar-SA']) {
      const t = i18n.getFixedT(lng, 'computers')
      expect(t('cols.reportedUser')).not.toBe('cols.reportedUser')
      expect(t('detail.reportedUser')).not.toBe('detail.reportedUser')
      expect(t('detail.reportedUserHint')).not.toBe('detail.reportedUserHint')
    }
    const en = i18n.getFixedT('en-US', 'computers')
    expect(en('cols.reportedUser')).toBe('Reported user')
    expect(en('detail.reportedUser')).toBe('Reported user')
    expect(en('fleet.searchPlaceholder')).toMatch(/reported user/i)
    const fr = i18n.getFixedT('fr-FR', 'computers')
    expect(fr('cols.reportedUser')).not.toMatch(/connecté/i)
  })
})

describe('ComputerDetailDrawer: unsupported and error codes are not refused orders (Linux pack merge)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  /** row.refused and telemetry.refused are the same ack list (sidecar admin_routes.py). */
  const linux = (refused) => ({
    ...row,
    os: 'linux',
    proxy_ok: true,
    bypass_alert: false,
    protection_state: 'protected',
    appliance_pin: 'pinned',
    needs_agent_update: false,
    refused,
    telemetry: { os: 'linux', proxy_ok: true, refused },
  })

  it('shows no key or signature refusal for a PC that reports only system codes', () => {
    const { cleanup } = renderDrawer({ row: linux(['dlp_clipboard:unsupported_wayland', 'dlp_print:error_cups_unreachable']) })
    const text = document.body.textContent || ''
    expect(text).toContain('Not supported on this system yet')
    expect(text).toContain('Not working on this computer')
    expect(text).not.toContain('refuses orders from the appliance')
    expect(text).not.toContain('did not sign them')
    expect(document.querySelector('[data-testid="pc-refused-orders"]')).toBeNull()
    cleanup()
  })

  it('lists only the genuine refusal when a system code sits next to it', () => {
    const { cleanup } = renderDrawer({ row: linux(['ca:bad_signature', 'dlp_clipboard:unsupported_wayland']) })
    const text = document.body.textContent || ''
    expect(text).toContain('refuses orders from the appliance')
    const list = document.querySelector('[data-testid="pc-refused-orders"]')?.textContent || ''
    expect(list).toContain('ca:bad_signature')
    expect(list).not.toContain('dlp_clipboard:unsupported_wayland')
    expect(text).toContain('Not supported on this system yet')
    cleanup()
  })

  it('still shows a code it does not know as refused', () => {
    const { cleanup } = renderDrawer({ row: linux(['dlp_print:quarantine_full']) })
    expect(document.body.textContent || '').toContain('refuses orders from the appliance')
    expect(document.querySelector('[data-testid="pc-refused-orders"]')?.textContent || '').toContain('dlp_print:quarantine_full')
    cleanup()
  })
})
