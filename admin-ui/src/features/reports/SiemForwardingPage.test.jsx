// @vitest-environment happy-dom
// Hunt P2 SIEM (OPS-01 / OPS-02 / OPS-03): the page must say truthfully that sending is paused
// and how many events wait, keep the saved webhook URL on re-save, and not offer CEF/LEEF for webhook.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import SiemForwardingPage from './SiemForwardingPage.jsx'

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => vi.fn() }
})

let getData = {}

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(() => Promise.resolve({ data: getData })),
    put: vi.fn(() => Promise.resolve({ data: {} })),
    post: vi.fn(() => Promise.resolve({ data: { status: 'ok' } })),
  },
}))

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
    cleanup: () => root.unmount(),
    async flush() {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 0))
      })
    },
  }
}

function button(container, re) {
  return Array.from(container.querySelectorAll('button')).find((b) => re.test(b.textContent || ''))
}

const webhookCfg = {
  enabled: true,
  destination_type: 'webhook',
  format: 'json',
  circuit_state: 'closed',
  webhook_url_set: true,
  // Round 3: the server masks to scheme://host[:port]; nothing from the path or query.
  webhook_url_masked: 'https://siem.example',
  waiting_count: 0,
}

describe('SIEM forwarding page (hunt P2)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('shows paused since and how many events wait while the circuit is open', async () => {
    getData = {
      ...webhookCfg,
      circuit_state: 'open',
      circuit_opened_at: '2026-12-21T10:05:00+00:00',
      circuit_next_retry_at: '2026-12-21T10:07:00+00:00',
      waiting_count: 7,
      last_error: 'http_status=503',
    }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    const text = container.textContent || ''
    expect(text).toMatch(/Paused since \d{1,2}:\d{2}/)
    expect(text).toMatch(/7 events waiting/)
    expect(text).toMatch(/http_status=503/)
    // The old copy promised a close that never came.
    expect(text).not.toMatch(/until the circuit closes/i)
    cleanup()
  })

  it('re-save keeps the saved URL: no webhook_url in the body, masked hint shown', async () => {
    getData = { ...webhookCfg }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(container.textContent).toMatch(/Saved destination: https:\/\/siem\.example/)
    expect(container.textContent).not.toMatch(/ends with/)
    await act(async () => {
      button(container, /^Save$/).click()
    })
    await flush()
    expect(api.put).toHaveBeenCalledTimes(1)
    const body = api.put.mock.calls[0][1]
    expect('webhook_url' in body).toBe(false)
    expect(body.clear_webhook_url).toBeFalsy()
    cleanup()
  })

  it('removing the saved URL is an explicit action', async () => {
    getData = { ...webhookCfg }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    const remove = button(container, /Remove saved URL/i)
    expect(remove).toBeTruthy()
    await act(async () => {
      remove.click()
    })
    await flush()
    expect(api.put).toHaveBeenCalledTimes(1)
    expect(api.put.mock.calls[0][1].clear_webhook_url).toBe(true)
    cleanup()
  })

  it('does not offer CEF/LEEF for webhook (webhook always sends JSON)', async () => {
    getData = { ...webhookCfg }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(container.querySelector('#siem-format')).toBeNull()
    expect(container.textContent).toMatch(/Webhook sends JSON/i)
    cleanup()
  })

  it('still offers CEF/LEEF for syslog', async () => {
    getData = { ...webhookCfg, destination_type: 'syslog', syslog_host: 'siem.example' }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(container.querySelector('#siem-format')).not.toBeNull()
    cleanup()
  })
})

describe('SIEM forwarding page (hunt P2 round 2)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('says before the click that Test sends 3 sample events marked test_event: true', async () => {
    getData = { ...webhookCfg }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(api.post).not.toHaveBeenCalled()
    const text = container.textContent || ''
    expect(text).toMatch(/3 sample events/)
    expect(text).toMatch(/test_event: true/)
    cleanup()
  })

  it('on HA says each gateway keeps its own waiting queue', async () => {
    getData = { ...webhookCfg, queue_scope: 'per_gateway', circuit_state: 'open', waiting_count: 2 }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(container.textContent).toMatch(/Each gateway keeps its own waiting queue/)
    cleanup()
  })

  it('on a single appliance does not talk about gateways', async () => {
    getData = { ...webhookCfg, queue_scope: 'appliance', circuit_state: 'open', waiting_count: 2 }
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    expect(container.textContent).not.toMatch(/Each gateway/)
    expect(container.textContent).toMatch(/survive restarts and updates/)
    cleanup()
  })
})

describe('SIEM forwarding page (hunt P2 round 3)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('says how many held events were discarded when the destination changed', async () => {
    getData = { ...webhookCfg, waiting_count: 4 }
    api.put.mockResolvedValueOnce({ data: { held_discarded: 4 } })
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    await act(async () => {
      button(container, /Remove saved URL/i).click()
    })
    await flush()
    expect(container.textContent).toMatch(/4 held events were discarded because the destination changed/)
    cleanup()
  })

  it('says nothing about discarded events when none were', async () => {
    getData = { ...webhookCfg }
    api.put.mockResolvedValueOnce({ data: { held_discarded: 0 } })
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    await act(async () => {
      button(container, /^Save$/).click()
    })
    await flush()
    expect(container.textContent).not.toMatch(/discarded/)
    cleanup()
  })
})

describe('SIEM forwarding page (hunt P2 round 4)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('shows the same discard message when a syslog destination change discarded held events', async () => {
    getData = { ...webhookCfg, destination_type: 'syslog', syslog_host: '10.0.0.9', waiting_count: 2 }
    api.put.mockResolvedValueOnce({ data: { held_discarded: 2 } })
    const { container, cleanup, flush } = render(<SiemForwardingPage />)
    await flush()
    await flush()
    await act(async () => {
      button(container, /^Save$/).click()
    })
    await flush()
    expect(container.textContent).toMatch(/2 held events were discarded because the destination changed/)
    cleanup()
  })
})
