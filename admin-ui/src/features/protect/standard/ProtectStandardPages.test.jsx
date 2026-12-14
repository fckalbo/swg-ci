// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { useAuth } from '@/app/AuthContext.jsx'
import FileScanningPage from './FileScanningPage.jsx'
import DnsBlockingPage from './DnsBlockingPage.jsx'
import PhishingPage from './PhishingPage.jsx'
import ReadableRulesContent from './ReadableRulesContent.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const {
  getScanStatus,
  getDnsBlockStatus,
  getDnsResolvers,
  getPhishStatus,
  getRegoStatus,
} = vi.hoisted(() => ({
  getScanStatus: vi.fn(),
  getDnsBlockStatus: vi.fn(),
  getDnsResolvers: vi.fn(),
  getPhishStatus: vi.fn(),
  getRegoStatus: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: vi.fn(() => ({ isSuperadmin: true })),
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getScanStatus,
    putScanSettings: vi.fn(),
    postScanFile: vi.fn(),
    getDnsBlockStatus,
    getDnsResolvers,
    getPhishStatus,
    postPhishCheck: vi.fn(),
    getRegoStatus,
  }
})

vi.mock('@/features/protect/api/usePolicyQueries.js', () => ({
  useWhitelistQuery: () => ({
    data: { domains: ['slack.com'], total: 50 },
    isPending: false,
    error: null,
  }),
  useBlocklistQuery: () => ({
    data: { domains: ['evil.example'], total: 30 },
    isPending: false,
    error: null,
  }),
  useOverridesQuery: () => ({
    data: { overrides: {} },
    isPending: false,
    error: null,
  }),
}))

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
  return { container, root, cleanup: () => root.unmount() }
}

async function flush() {
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50))
  })
}

describe('Protect standard pages', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(useAuth).mockReturnValue({ isSuperadmin: true })
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('screen 41 — shows scanner-down notice when clamav is unreachable', async () => {
    getScanStatus.mockResolvedValue({ ff_file_scan_enabled: true, clamav_up: false, scan_fail_mode: 'detect_only' })
    const { container, cleanup } = render(<FileScanningPage />)
    await flush()
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-scanner-down"]')).toBeTruthy()
    })
    cleanup()
  })

  it('screen 42 — non-superadmin sees view-only copy and no Save button', async () => {
    getScanStatus.mockResolvedValue({ ff_file_scan_enabled: true, clamav_up: true, scan_fail_mode: 'detect_only' })
    vi.mocked(useAuth).mockReturnValue({ isSuperadmin: false })
    const { container, cleanup } = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-settings"]')).toBeTruthy()
    })
    expect(container.querySelector('[data-testid="file-scan-settings"]')?.textContent).toMatch(/super admin/i)
    const saveBtn = [...container.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Save')
    expect(saveBtn).toBeUndefined()
    cleanup()
  })

  it('screen 44 — DNS flag on still shows roadmap not-enabled card', async () => {
    getDnsBlockStatus.mockResolvedValue({ ff_dns_blocking_enabled: true, configured: true })
    getDnsResolvers.mockResolvedValue({ resolvers: ['10.0.0.1'] })
    const { container, cleanup } = render(<DnsBlockingPage />)
    await flush()
    expect(container.querySelector('[data-testid="dns-blocking-roadmap"]')).toBeTruthy()
    expect(container.textContent).toMatch(/not turned on/i)
    cleanup()
  })

  it('screen 46 — phishing off empty state', async () => {
    getPhishStatus.mockResolvedValue({ configured: false })
    const { container, cleanup } = render(<PhishingPage />)
    await flush()
    expect(container.querySelector('[data-testid="phishing-off"]')).toBeTruthy()
    cleanup()
  })

  it('screen 48 — Apply button disabled', async () => {
    getRegoStatus.mockResolvedValue({ ff_opa_enabled: false })
    const { container, cleanup } = render(<ReadableRulesContent />)
    await flush()
    const apply = container.querySelector('[data-testid="rego-apply-button"]')
    expect(apply).toBeTruthy()
    expect(apply.hasAttribute('disabled')).toBe(true)
    cleanup()
  })
})
