// @vitest-environment happy-dom
// W9-1 CTO ruling Q-SIEM, option 3: under load a TLS 1.3 receiver that refuses the client
// certificate can make the trip read `write_failed:ECONNRESET` instead of
// `tls_client_cert_required`. A refused certificate means nothing was sent (a mid-session write
// failure may already have delivered earlier events, so the hint scopes "nothing sent" to the refusal). The console keeps the raw error and adds
// one hint that a refused certificate is one cause, only when the export sends a client certificate.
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

const h = vi.hoisted(() => ({ getData: {} }))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => vi.fn() }
})

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(() => Promise.resolve({ data: h.getData })),
    put: vi.fn(() => Promise.resolve({ data: {} })),
    post: vi.fn(() => Promise.resolve({ data: {} })),
  },
}))

const FP = 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89'
const EN_HINT =
  'This export sends a client certificate. If the receiver refused that certificate, nothing was sent, and the refusal can show up here as a write failure. Check that the receiver trusts this certificate.'

// A TLS syslog destination whose circuit is open (the trip).
const TRIPPED = {
  enabled: true,
  destination_type: 'syslog',
  syslog_host: 'siem.example',
  syslog_port: 6514,
  format: 'json',
  include_investigation_cases: true,
  include_notifications: true,
  batch_size: 100,
  batch_interval_sec: 5,
  circuit_state: 'open',
  circuit_opened_at: '2026-12-21T10:05:00+00:00',
  waiting_count: 3,
  webhook_url_set: false,
  syslog_transport: 'tls',
  syslog_transport_proposed: false,
  may_lose_events: false,
  syslog_trust: 'custom_ca',
  syslog_hostname: 'amastan',
  privacy_user_code: true,
  privacy_no_url_path: true,
  privacy_blocks_only: false,
  privacy_upgrade_notice: false,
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
      for (let i = 0; i < 2; i += 1) {
        await act(async () => {
          await new Promise((r) => setTimeout(r, 0))
        })
      }
    },
  }
}

async function pageText(cfg) {
  h.getData = cfg
  const view = render(<SiemForwardingPage />)
  await view.flush()
  return view.container.textContent || ''
}

afterEach(() => {
  document.body.innerHTML = ''
  vi.clearAllMocks()
})

describe('SIEM write failure with a client certificate (W9-1 Q-SIEM option 3)', () => {
  it('shows the hint after the raw error for write_failed when a client certificate is set', async () => {
    const text = await pageText({
      ...TRIPPED,
      last_error: 'write_failed:ECONNRESET',
      syslog_client_cert_fingerprint_sha256: FP,
    })
    expect(text).toContain('write_failed:ECONNRESET')
    expect(text).toContain(EN_HINT)
    expect(text.indexOf(EN_HINT)).toBeGreaterThan(text.indexOf('write_failed:ECONNRESET'))
  })

  it('is not shown for write_failed without a client certificate', async () => {
    const text = await pageText({ ...TRIPPED, last_error: 'write_failed:ECONNRESET' })
    expect(text).toContain('write_failed:ECONNRESET')
    expect(text).not.toContain(EN_HINT)
  })

  it.each([
    ['connect_failed', 'connect_failed:ECONNREFUSED'],
    ['tls_client_cert_required', 'tls_client_cert_required'],
    ['an empty error', ''],
  ])('is not shown for %s, even with a client certificate', async (_name, err) => {
    const text = await pageText({ ...TRIPPED, last_error: err, syslog_client_cert_fingerprint_sha256: FP })
    expect(text).not.toContain(EN_HINT)
  })

  it('has the key in en-US, fr-FR and ar-SA, and the Arabic is Arabic', () => {
    expect(en.siem.writeFailedCertHint).toBe(EN_HINT)
    expect(i18n.t('reports:siem.writeFailedCertHint', { lng: 'en-US' })).toBe(EN_HINT)
    for (const [, locale] of [['fr-FR', fr], ['ar-SA', ar]]) {
      const v = locale.siem.writeFailedCertHint
      expect(typeof v).toBe('string')
      expect(v.trim().length).toBeGreaterThan(20)
      expect(v).not.toBe(EN_HINT)
    }
    expect(fr.siem.writeFailedCertHint).toMatch(/certificat/i)
    const arabicLetters = (ar.siem.writeFailedCertHint.match(/[؀-ۿ]/g) || []).length
    const latinLetters = (ar.siem.writeFailedCertHint.match(/[A-Za-z]/g) || []).length
    expect(arabicLetters).toBeGreaterThan(40)
    expect(latinLetters).toBe(0)
  })
})
