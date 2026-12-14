// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ADVANCED_NAV_KEY } from './lib/advancedNavStorage.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const authState = vi.hoisted(() => ({
  isAdmin: true,
  isSuperadmin: true,
  canAuditRead: true,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => authState,
}))

const apiGet = vi.hoisted(() => vi.fn())
const apiPost = vi.hoisted(() => vi.fn())

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => apiGet(...args),
    post: (...args) => apiPost(...args),
  },
}))

const getIntelStatus = vi.hoisted(() => vi.fn())
vi.mock('@/shared/lib/adminApi.js', () => ({
  getIntelStatus: (...a) => getIntelStatus(...a),
  postIntelRefresh: vi.fn(),
}))

vi.mock('@/shared/lib/scriptsApi.js', () => ({
  authCheck: vi.fn().mockResolvedValue({ roles: ['superadmin'] }),
  getScriptsRegistry: vi.fn().mockResolvedValue({
    scripts: [
      { name: 'retrain_edge', description: 'Retrain', http_runnable: true, mock_only: false, args_hint: '(no arguments)' },
      { name: 'generate_jwt', description: 'JWT', http_runnable: false, mock_only: false, args_hint: '--sub ops' },
    ],
  }),
  getScriptExecutions: vi.fn().mockResolvedValue({ executions: [{ script_name: 'x', status: 'ok', started_at: 't' }] }),
  runScript: vi.fn().mockResolvedValue({}),
}))

import HonestyGatesPage from './HonestyGatesPage.jsx'
import ScriptsPage from './ScriptsPage.jsx'
import ThreatIntelPage from './ThreatIntelPage.jsx'
import ProxyCompliancePage from './ProxyCompliancePage.jsx'
import OptionalPacksPage from './OptionalPacksPage.jsx'

function render(ui) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>{ui}</MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root }
}

describe('Advanced pages (rendered)', () => {
  beforeEach(() => {
    authState.isAdmin = true
    authState.isSuperadmin = true
    authState.canAuditRead = true
    apiGet.mockReset()
    apiPost.mockReset()
    getIntelStatus.mockReset()
    localStorage.removeItem(ADVANCED_NAV_KEY)
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('Scripts shows superadmin lock for admin without superadmin', async () => {
    authState.isSuperadmin = false
    const { container } = render(<ScriptsPage />)
    expect(container.textContent).toMatch(/Super admin only/i)
  })

  it('shows Advanced-off Notice when rail toggle is hidden', async () => {
    localStorage.setItem(ADVANCED_NAV_KEY, JSON.stringify(false))
    apiGet.mockResolvedValueOnce({ data: { locks: [], sensors: [] } })
    const { container } = render(<HonestyGatesPage />)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80))
    })
    expect(container.textContent).toMatch(/hidden in your menu/i)
  })

  it('intel stale banner when sync is old', async () => {
    getIntelStatus.mockResolvedValueOnce({
      ff_intel_enabled: true,
      synced_at: new Date(Date.now() - 48 * 3600 * 1000).toISOString(),
      counts: { urls: 1, domains: 2 },
      freshness: { feeds: [{ name: 'test', last_sync_age: 200000, badge: 'stale' }] },
    })
    const { container } = render(<ThreatIntelPage />)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80))
    })
    expect(container.textContent).toMatch(/out of date/i)
  })

  it('proxy compliance not configured notice', async () => {
    apiGet.mockResolvedValueOnce({ data: { configured: false } })
    const { container } = render(<ProxyCompliancePage />)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80))
    })
    expect(container.textContent).toMatch(/Not configured/i)
  })

  it('typed ACCEPT posts /accept with { confirm: true }', async () => {
    apiGet.mockImplementation((url) => {
      const path = String(url)
      if (path.includes('urlvet')) return Promise.resolve({ data: { enabled: false, ff_enabled: true } })
      if (path.includes('mail-pack')) return Promise.resolve({ data: { enabled: false, ff_enabled: false } })
      return Promise.resolve({ data: {} })
    })
    apiPost.mockResolvedValue({ data: { enabled: true } })
    const { container } = render(<OptionalPacksPage />)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 150))
    })
    const acceptBtn = container.querySelector('[data-testid="pack-urlvet"] button')
    expect(acceptBtn).toBeTruthy()
    expect(acceptBtn.disabled).toBe(false)
    await act(async () => {
      acceptBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 40))
    })
    const input = document.body.querySelector('[role="alertdialog"] input, .ksar-dialog input')
    expect(input).toBeTruthy()
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set
      setter.call(input, 'ACCEPT')
      input.dispatchEvent(new Event('input', { bubbles: true }))
      input.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    const confirmBtn = Array.from(document.body.querySelectorAll('[role="alertdialog"] button')).find(
      (b) => !b.disabled && !/cancel/i.test(b.textContent || ''),
    )
    expect(confirmBtn).toBeTruthy()
    await act(async () => {
      confirmBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 40))
    })
    expect(apiPost).toHaveBeenCalledWith('/api/v1/security/urlvet-pack/accept', { confirm: true })
  })

  it('pack accept is disabled when ff_enabled is false', async () => {
    apiGet.mockImplementation((url) => {
      const path = String(url)
      if (path.includes('urlvet')) return Promise.resolve({ data: { enabled: false, ff_enabled: false } })
      if (path.includes('mail-pack')) return Promise.resolve({ data: { enabled: false, ff_enabled: false } })
      return Promise.resolve({ data: {} })
    })
    const { container } = render(<OptionalPacksPage />)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80))
    })
    expect(container.textContent).toMatch(/Not available on this appliance/i)
    const urlvet = container.querySelector('[data-testid="pack-urlvet"] button')
    expect(urlvet?.disabled).toBe(true)
  })
})
