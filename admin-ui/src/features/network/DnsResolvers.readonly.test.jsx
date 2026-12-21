// @vitest-environment happy-dom
/**
 * C-04 (broken-hunt 2026-12-21): Network › Name servers saved a list nothing reads and showed
 * 8.8.8.8 / 1.1.1.1 on a new box. The page now shows the resolvers the gateways really use (read-only)
 * and how to change them; a failed read is an error, never a made-up default.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import DnsResolversFeature from './DnsResolvers.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true
const t = i18n.getFixedT('en-US', 'system')

const h = vi.hoisted(() => ({ getDnsResolvers: vi.fn(), postDnsVerify: vi.fn() }))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, getDnsResolvers: h.getDnsResolvers, postDnsVerify: h.postDnsVerify }
})

async function render() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <DnsResolversFeature embedded />
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 20))
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

describe('Name servers (read-only, in force)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('lists the resolvers in force and where they come from, with no edit or apply control', async () => {
    h.getDnsResolvers.mockResolvedValue({
      resolvers: ['10.9.8.7', '10.9.8.8:5353'],
      source: '/run/systemd/resolve/resolv.conf',
      read_only: true,
      change_how: 'Set SWG_PROXY_DNS_RESOLVERS in /opt/amastan/.env, then restart amastan-stack.',
    })
    const { container, cleanup } = await render()
    const text = container.textContent
    expect(text).toContain('10.9.8.7')
    expect(text).toContain('10.9.8.8:5353')
    expect(text).toContain('/run/systemd/resolve/resolv.conf')
    expect(text).toContain(t('networkDns.inForceTitle'))
    expect(text).toContain('SWG_PROXY_DNS_RESOLVERS')
    expect(text).not.toContain('8.8.8.8')
    const buttons = [...container.querySelectorAll('button')].map((b) => b.textContent.trim())
    expect(buttons).not.toContain(t('networkDns.apply'))
    expect(buttons).not.toContain(t('networkDns.add'))
    // Only the hostname box of the lookup test is editable.
    expect(container.querySelectorAll('input').length).toBe(1)
    cleanup()
  })

  it('shows a failed read as an error, never 8.8.8.8', async () => {
    h.getDnsResolvers.mockRejectedValue(Object.assign(new Error('503'), { response: { status: 503, data: { detail: 'proxy-dns.json is missing' } } }))
    const { container, cleanup } = await render()
    expect(container.textContent).toContain(t('networkDns.loadError'))
    expect(container.textContent).not.toContain('8.8.8.8')
    cleanup()
  })

  it('no longer calls the save API', () => {
    const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'DnsResolvers.jsx'), 'utf8')
    expect(src).not.toMatch(/putDnsResolvers/)
    expect(src).not.toMatch(/8\.8\.8\.8/)
    const api = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../shared/lib/adminApi.js'), 'utf8')
    expect(api).not.toMatch(/api\.put\('\/admin\/network\/dns'/)
  })
})
