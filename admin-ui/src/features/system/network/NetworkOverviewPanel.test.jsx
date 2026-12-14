// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import NetworkOverviewPanel from './NetworkOverviewPanel.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({
  auth: { isSuperadmin: false, isAdmin: true },
  isolation: {
    mode: 'isolated',
    management_address: '10.213.5.10',
    data_address: '10.213.5.11',
    can_isolate: true,
  },
  caps: { host_network_manageable: false },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getNetworkIsolation: vi.fn(async () => h.isolation),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: h.caps, isPending: false, isError: false }),
}))

vi.mock('@/features/network/components/ApplianceNetworkWizard.jsx', () => ({
  default: () => null,
}))

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function renderPanel() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <NetworkOverviewPanel />
      </QueryClientProvider>,
    )
  })
  // Allow react-query to settle the isolation fetch.
  for (let i = 0; i < 40; i += 1) {
    if ((container.textContent || '').includes('10.213.5.10')) break
    await act(async () => {
      await sleep(10)
    })
  }
  return { container, root }
}

afterEach(() => {
  document.body.innerHTML = ''
  h.auth = { isSuperadmin: false, isAdmin: true }
  h.caps = { host_network_manageable: false }
})

describe('NetworkOverviewPanel (W3-N / F-077 / F-110)', () => {
  it('shows Isolated and real plane ports (not 8080/8090)', async () => {
    const { container } = await renderPanel()
    const text = container.textContent || ''
    expect(text).toMatch(/Isolated/i)
    expect(text).toContain('10.213.5.10')
    expect(text).toContain('10.213.5.11')
    expect(text).toContain('8443')
    expect(text).toContain('8010')
    expect(text).not.toMatch(/8080\s*\/\s*8090/)
  })

  it('lets an admin read addresses without the isolate action', async () => {
    const { container } = await renderPanel()
    const text = container.textContent || ''
    expect(text).toContain('10.213.5.10')
    expect(text).not.toMatch(/Isolate…/)
  })

  it('explains support-menu address changes when the host agent is absent', async () => {
    const { container } = await renderPanel()
    const text = container.textContent || ''
    expect(text.toLowerCase()).toMatch(/support menu/)
  })
})
