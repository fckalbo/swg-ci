// @vitest-environment happy-dom
// W9-1 ruling R3 (fit review B), items 1, 2 and 4:
// - picking Syslog on a new destination shows TLS, port 6514 and the §14.1 privacy defaults, and
//   Save sends exactly that (every W9 field explicitly);
// - an upgraded r1.1.0 row is shown and saved as stored (UDP, switches off);
// - the "blocks only" hint states the real rule (admin changes are not sent), en/fr/ar;
// - the TLS receipt claims acceptance only from a real Test result; otherwise "not tested yet".
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import en from '@/i18n/locales/en-US/reports.json'
import fr from '@/i18n/locales/fr-FR/reports.json'
import ar from '@/i18n/locales/ar-SA/reports.json'
import SiemForwardingPage from './SiemForwardingPage.jsx'

const h = vi.hoisted(() => ({ getData: {}, postData: {} }))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => vi.fn() }
})

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(() => Promise.resolve({ data: h.getData })),
    put: vi.fn(() => Promise.resolve({ data: {} })),
    post: vi.fn(() => Promise.resolve({ data: h.postData })),
  },
}))

// What GET returns for a box with no destination yet (routes.py _public_view, R3).
const NEW_DEST = {
  enabled: false,
  destination_type: 'none',
  syslog_host: '',
  syslog_port: 514,
  format: 'json',
  include_investigation_cases: true,
  include_notifications: true,
  batch_size: 100,
  batch_interval_sec: 5,
  circuit_state: 'closed',
  webhook_url_set: false,
  waiting_count: 0,
  syslog_transport: 'tls',
  syslog_transport_proposed: true,
  may_lose_events: false,
  syslog_trust: 'system_store',
  syslog_hostname: 'amastan',
  privacy_user_code: true,
  privacy_no_url_path: true,
  privacy_blocks_only: false,
  privacy_upgrade_notice: false,
}
const R110 = {
  ...NEW_DEST,
  enabled: true,
  destination_type: 'syslog',
  syslog_host: 'siem.example',
  syslog_transport: 'udp',
  syslog_transport_proposed: false,
  may_lose_events: true,
  privacy_user_code: false,
  privacy_no_url_path: false,
  privacy_blocks_only: false,
  privacy_upgrade_notice: true,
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

function pick(select, value) {
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(select, value)
    select.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

function button(container, re) {
  return Array.from(container.querySelectorAll('button')).find((b) => re.test(b.textContent || ''))
}

function switches(c) {
  return ['#siem-privacy-user-code', '#siem-privacy-no-url-path', '#siem-privacy-blocks-only'].map(
    (id) => c.querySelector(id)?.getAttribute('aria-checked'),
  )
}

afterEach(() => {
  document.body.innerHTML = ''
  vi.clearAllMocks()
})

describe('SIEM page shows what Save creates (W9-1 R3 item 1)', () => {
  it('picking Syslog on a new destination proposes TLS, 6514 and the privacy defaults', async () => {
    h.getData = NEW_DEST
    const view = render(<SiemForwardingPage />)
    await view.flush()
    pick(view.container.querySelector('#siem-destination'), 'syslog')
    await view.flush()
    const c = view.container
    expect(c.querySelector('#siem-transport').value).toBe('tls')
    expect(c.querySelector('#siem-syslog-port').value).toBe('6514')
    expect(switches(c)).toEqual(['true', 'true', 'false'])
    expect(c.textContent).not.toContain(i18n.t('reports:siem.mayLoseEvents'))
  })

  it('saves exactly what it showed, every W9 field explicitly', async () => {
    h.getData = NEW_DEST
    const view = render(<SiemForwardingPage />)
    await view.flush()
    pick(view.container.querySelector('#siem-destination'), 'syslog')
    await view.flush()
    await act(async () => {
      button(view.container, /^Save$/).click()
    })
    expect(api.put).toHaveBeenCalledTimes(1)
    const body = api.put.mock.calls[0][1]
    expect(body).toMatchObject({
      destination_type: 'syslog',
      syslog_transport: 'tls',
      syslog_port: 6514,
      syslog_hostname: 'amastan',
      privacy_user_code: true,
      privacy_no_url_path: true,
      privacy_blocks_only: false,
    })
  })

  it('UDP and TLS swap the default port, never a port the admin typed', async () => {
    h.getData = NEW_DEST
    const view = render(<SiemForwardingPage />)
    await view.flush()
    pick(view.container.querySelector('#siem-destination'), 'syslog')
    await view.flush()
    pick(view.container.querySelector('#siem-transport'), 'udp')
    await view.flush()
    expect(view.container.querySelector('#siem-syslog-port').value).toBe('514')
    pick(view.container.querySelector('#siem-transport'), 'tls')
    await view.flush()
    expect(view.container.querySelector('#siem-syslog-port').value).toBe('6514')
  })

  it('an upgraded r1.1.0 row is shown and saved as stored: UDP, 514, switches off', async () => {
    h.getData = R110
    const view = render(<SiemForwardingPage />)
    await view.flush()
    const c = view.container
    expect(c.querySelector('#siem-transport').value).toBe('udp')
    expect(c.querySelector('#siem-syslog-port').value).toBe('514')
    expect(switches(c)).toEqual(['false', 'false', 'false'])
    expect(c.textContent).toContain(i18n.t('reports:siem.mayLoseEvents'))
    await act(async () => {
      button(c, /^Save$/).click()
    })
    expect(api.put.mock.calls[0][1]).toMatchObject({
      syslog_transport: 'udp',
      syslog_port: 514,
      privacy_user_code: false,
      privacy_no_url_path: false,
      privacy_blocks_only: false,
    })
  })
})

describe('"Blocks only" hint states the real rule (W9-1 R3 item 2, §13.3)', () => {
  it.each([
    ['en-US', en, /admin changes are not sent/i],
    ['fr-FR', fr, /changements d’admin[a-z]* ne sont pas envoyés/i],
    ['ar-SA', ar, /تغييرات المسؤول لا تُرسل/],
  ])('%s says admin changes are not sent', (_lng, bundle, re) => {
    const hint = bundle.siem.privacyBlocksOnlyHint
    expect(hint).toMatch(re)
    // The old hint said they were "still sent" (wrong: blocks-only drops admin_action).
    expect(hint).not.toMatch(/still sent|toujours envoyés|وتُرسل دائمًا/)
  })
})

describe('TLS receipt only from a real Test result (W9-1 R3 item 4)', () => {
  const TLS = { ...R110, syslog_transport: 'tls', syslog_port: 6514, may_lose_events: false, privacy_upgrade_notice: false }

  it('says "not tested yet" before any Test', async () => {
    h.getData = TLS
    const view = render(<SiemForwardingPage />)
    await view.flush()
    expect(view.container.textContent).toContain(i18n.t('reports:siem.receiptTlsNotTested'))
    expect(view.container.textContent).not.toContain(i18n.t('reports:siem.receiptTls'))
  })

  it('claims acceptance after a Test the worker reports sent over TLS', async () => {
    h.getData = TLS
    h.postData = { status: 'ok', transport: 'tls', message: 'Test json line sent to syslog over tls' }
    const view = render(<SiemForwardingPage />)
    await view.flush()
    await act(async () => {
      button(view.container, /Send test event/).click()
    })
    await view.flush()
    expect(view.container.textContent).toContain(i18n.t('reports:siem.receiptTls'))
  })

  it.each([
    ['a failed Test', { status: 'not_sent', error: 'tls_untrusted_ca', transport: 'tls', message: 'not sent' }],
    ['no exporter', { status: 'not_sent', error: 'exporter_unavailable', message: 'not sent' }],
    ['an ok without a transport', { status: 'ok', message: 'Test sent' }],
  ])('stays "not tested yet" after %s', async (_label, result) => {
    h.getData = TLS
    h.postData = result
    const view = render(<SiemForwardingPage />)
    await view.flush()
    await act(async () => {
      button(view.container, /Send test event/).click()
    })
    await view.flush()
    expect(view.container.textContent).toContain(i18n.t('reports:siem.receiptTlsNotTested'))
    expect(view.container.textContent).not.toContain(i18n.t('reports:siem.receiptTls'))
  })
})
