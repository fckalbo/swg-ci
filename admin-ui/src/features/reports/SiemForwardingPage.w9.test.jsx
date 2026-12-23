// @vitest-environment happy-dom
// W9-1 (design: docs/design/w9-1-siem-tls.md §7): TLS syslog on the SIEM page.
// - UDP is shown as "may lose events"; TLS is the other transport.
// - There is no "skip verification" control in any form.
// - The stored CA is shown by its fingerprint, never as a PEM.
// - The new strings exist in en-US, fr-FR and ar-SA (Arabic is Arabic, not a copy).
// Runs with the W8 console switch off (the shipped default) and on (the page is in the W8 shell).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import en from '@/i18n/locales/en-US/reports.json'
import fr from '@/i18n/locales/fr-FR/reports.json'
import ar from '@/i18n/locales/ar-SA/reports.json'
import SiemForwardingPage from './SiemForwardingPage.jsx'

const h = vi.hoisted(() => ({ w8: { ready: true, on: false }, getData: {} }))

vi.mock('@/app/consoleW8.js', async (importOriginal) => ({
  ...(await importOriginal()),
  useConsoleW8: () => h.w8,
}))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => vi.fn() }
})

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(() => Promise.resolve({ data: h.getData })),
    put: vi.fn(() => Promise.resolve({ data: {} })),
    post: vi.fn(() => Promise.resolve({ data: { status: 'ok' } })),
  },
}))

const NEW_KEYS = [
  'siem.transport',
  'siem.transportTls',
  'siem.transportUdp',
  'siem.mayLoseEvents',
  'siem.caUpload',
  'siem.caFingerprint',
  'siem.clientCert',
  'siem.clientKeySet',
  'siem.privacyUserCode',
  'siem.privacyNoUrlPath',
  'siem.privacyBlocksOnly',
  // R3 item 14 (design §13.14): trust anchor, upgrade banner, http webhook, export path, hostname.
  'siem.trustedBySystemStore',
  'siem.trustedByYourCa',
  'siem.privacyUpgradeBanner',
  'siem.notEncrypted',
  'siem.exportPathNotReady',
  'siem.exportPathExporterDown',
  'siem.syslogHostname',
  // R4 item 8 (design §14.8): the egress is degraded (still sending, closes after 60 s).
  'siem.exportPathDegraded',
  // R4e item 1 (design §14.13): a box without the host firewall (the lab) holds exports.
  'siem.exportPathLabNoHostFirewall',
]

const CA_FP = 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89'

const base = {
  enabled: true,
  destination_type: 'syslog',
  syslog_host: 'siem.example',
  format: 'json',
  circuit_state: 'closed',
  webhook_url_set: false,
  waiting_count: 0,
}
const udpCfg = { ...base, syslog_transport: 'udp', syslog_port: 514, may_lose_events: true }
const tlsCfg = {
  ...base,
  syslog_transport: 'tls',
  syslog_port: 6514,
  may_lose_events: false,
  syslog_ca_fingerprint_sha256: CA_FP,
  syslog_ca_subject: 'CN=Customer SIEM CA',
  syslog_client_key_set: false,
}

function render(el) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>{el}</MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return {
    container,
    async flush() {
      // Two rounds, as SiemForwardingPage.test.jsx does: react-query notifies on its own
      // setTimeout(0), queued after the first one, so one round races the query result.
      for (let i = 0; i < 2; i += 1) {
        await act(async () => {
          await new Promise((r) => setTimeout(r, 0))
        })
      }
    },
  }
}

function get(obj, path) {
  return path.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj)
}

function controlsText(container) {
  const parts = []
  for (const el of container.querySelectorAll('input, select, textarea, button, label, option')) {
    parts.push(el.textContent || '', el.getAttribute('id') || '', el.getAttribute('name') || '')
    parts.push(el.getAttribute('aria-label') || '', el.getAttribute('value') || '')
  }
  return parts.join(' | ')
}

describe.each([
  ['W8 switch off (default)', false],
  ['W8 switch on', true],
])('SIEM page TLS syslog (W9-1), %s', (_label, on) => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('offers TLS and UDP, and says UDP may lose events', async () => {
    h.w8 = { ready: true, on }
    h.getData = udpCfg
    const view = render(<SiemForwardingPage />)
    await view.flush()
    const transport = view.container.querySelector('#siem-transport')
    expect(transport, 'a transport choice exists').not.toBeNull()
    const values = Array.from(transport.querySelectorAll('option')).map((o) => o.value)
    expect(values).toEqual(expect.arrayContaining(['tls', 'udp']))
    const mayLose = i18n.t('reports:siem.mayLoseEvents')
    expect(mayLose).not.toBe('siem.mayLoseEvents')
    expect(view.container.textContent).toContain(mayLose)
  })

  it('shows the CA by fingerprint and has no skip-verification control', async () => {
    h.w8 = { ready: true, on }
    h.getData = tlsCfg
    const view = render(<SiemForwardingPage />)
    await view.flush()
    expect(view.container.textContent).toContain(CA_FP)
    expect(view.container.textContent).not.toContain('BEGIN CERTIFICATE')
    expect(view.container.textContent).not.toContain(i18n.t('reports:siem.mayLoseEvents'))
    expect(controlsText(view.container)).not.toMatch(/verif|insecure|skip/i)
  })
})

describe.each([
  ['W8 switch off (default)', false],
  ['W8 switch on', true],
])('SIEM page W9-1 round 3, %s', (_label, on) => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  async function show(data) {
    h.w8 = { ready: true, on }
    h.getData = data
    const view = render(<SiemForwardingPage />)
    await view.flush()
    return view.container
  }

  function t(key) {
    const s = i18n.t(`reports:${key}`)
    expect(s, `${key} is translated`).not.toBe(key)
    return s
  }

  it('says "trusted by: system store" when no CA is uploaded, and "your CA" when one is', async () => {
    let c = await show({ ...tlsCfg, syslog_trust: 'system_store', syslog_ca_fingerprint_sha256: null })
    expect(c.textContent).toContain(t('siem.trustedBySystemStore'))
    expect(c.textContent).not.toContain(t('siem.trustedByYourCa'))
    document.body.innerHTML = ''
    c = await show({ ...tlsCfg, syslog_trust: 'custom_ca' })
    expect(c.textContent).toContain(t('siem.trustedByYourCa'))
    expect(c.textContent).toContain(CA_FP)
  })

  it('shows the upgrade privacy banner only when the API says the switches were kept off on upgrade', async () => {
    let c = await show({ ...tlsCfg, privacy_upgrade_notice: true })
    expect(c.textContent).toContain(t('siem.privacyUpgradeBanner'))
    document.body.innerHTML = ''
    c = await show({ ...tlsCfg, privacy_upgrade_notice: false })
    expect(c.textContent).not.toContain(t('siem.privacyUpgradeBanner'))
  })

  it('marks an http webhook as not encrypted', async () => {
    const c = await show({ ...base, destination_type: 'webhook', webhook_url_set: true, not_encrypted: true })
    expect(c.textContent).toContain(t('siem.notEncrypted'))
  })

  it('shows when the export path is down or not ready', async () => {
    let c = await show({ ...tlsCfg, export_path: { state: 'exporter_down' } })
    expect(c.textContent).toContain(t('siem.exportPathExporterDown'))
    document.body.innerHTML = ''
    c = await show({ ...tlsCfg, export_path: { state: 'not_ready', reason: 'subnet_collision:customer_lan:172.31.4.0/24' } })
    expect(c.textContent).toContain(t('siem.exportPathNotReady'))
    expect(c.textContent).toContain('subnet_collision')
    document.body.innerHTML = ''
    c = await show({ ...tlsCfg, export_path: { state: 'ready' } })
    expect(c.textContent).not.toContain(t('siem.exportPathExporterDown'))
    expect(c.textContent).not.toContain(t('siem.exportPathNotReady'))
  })

  it('says the export path is degraded and still sending, with the reason (R4 item 8)', async () => {
    const c = await show({
      ...tlsCfg,
      export_path: { state: 'degraded', reason: 'mgmt_nic_down', closes_in_sec: 35 },
    })
    expect(c.textContent).toContain(t('siem.exportPathDegraded'))
    expect(c.textContent).toContain('mgmt_nic_down')
    expect(c.textContent).not.toContain(t('siem.exportPathNotReady'))
  })

  it('says plainly that a box without the host firewall holds exports (R4e item 1)', async () => {
    const c = await show({ ...tlsCfg, export_path: { state: 'not_ready', reason: 'lab_no_host_firewall' } })
    expect(c.textContent).toContain(t('siem.exportPathLabNoHostFirewall'))
  })

  it('has a syslog hostname field filled from the API', async () => {
    const c = await show({ ...tlsCfg, syslog_hostname: 'soc-edge-01' })
    const input = c.querySelector('#siem-syslog-hostname')
    expect(input, 'a hostname field exists').not.toBeNull()
    expect(input.value).toBe('soc-edge-01')
  })
})

describe('SIEM page W9-1 strings', () => {
  it.each(NEW_KEYS)('%s exists in en-US, fr-FR and ar-SA, and the Arabic is Arabic', (key) => {
    for (const [lng, bundle] of [
      ['en-US', en],
      ['fr-FR', fr],
      ['ar-SA', ar],
    ]) {
      const value = get(bundle, key)
      expect(typeof value === 'string' && value.trim().length > 0, `${lng} ${key}`).toBe(true)
    }
    expect(get(ar, key)).toMatch(/[؀-ۿ]/)
    expect(get(ar, key)).not.toBe(get(fr, key))
  })
})
