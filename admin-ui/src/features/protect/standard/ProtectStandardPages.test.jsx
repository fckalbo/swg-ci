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

  it('BE-03 — install flag off: no "Scanner ready", says how to turn it on, switch disabled', async () => {
    getScanStatus.mockResolvedValue({
      ff_file_scan_enabled: false,
      clamav_up: true,
      scan_fail_mode: 'detect_only',
      install_flag_on: false,
      admin_switch_on: true,
      off_reason: 'install_flag_off',
      https_downloads_scanned: false,
    })
    const { container, cleanup } = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-install-off"]')).toBeTruthy()
    })
    const text = container.textContent || ''
    expect(text).not.toMatch(/Scanner ready/)
    expect(text).toMatch(/Scanning off/)
    expect(container.querySelector('[data-testid="file-scan-install-off"]')?.textContent).toMatch(/FF_FILE_SCAN_ENABLED=1/)
    expect(container.querySelector('#file-scan-enabled')?.hasAttribute('disabled')).toBe(true)
    cleanup()
  })

  it('BE-03 r3 — the switch shows the stored admin switch (admin_switch_on), not the effective state', async () => {
    for (const stored of [true, false]) {
      getScanStatus.mockResolvedValue({
        ff_file_scan_enabled: false,
        scanning_active: false,
        clamav_up: true,
        scan_fail_mode: 'detect_only',
        install_flag_on: false,
        admin_switch_on: stored,
        off_reason: 'install_flag_off',
        https_downloads_scanned: false,
      })
      const r = render(<FileScanningPage />)
      await vi.waitFor(() => {
        expect(r.container.querySelector('#file-scan-enabled')).toBeTruthy()
      })
      const sw = r.container.querySelector('#file-scan-enabled')
      expect(sw?.getAttribute('aria-checked')).toBe(String(stored))
      expect(sw?.hasAttribute('disabled')).toBe(true)
      expect(r.container.textContent).toMatch(/Scanning off/)
      // Nothing to save: the page is not dirty just because the effective state differs.
      const saveBtn = [...r.container.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Save')
      expect(saveBtn?.hasAttribute('disabled')).toBe(true)
      r.cleanup()
      document.body.innerHTML = ''
    }
  })

  it('BE-03 — install flag on: "Scanner ready" and no install notice', async () => {
    getScanStatus.mockResolvedValue({
      ff_file_scan_enabled: true,
      clamav_up: true,
      scan_fail_mode: 'detect_only',
      install_flag_on: true,
      off_reason: null,
      https_downloads_scanned: true,
    })
    const { container, cleanup } = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-settings"]')).toBeTruthy()
    })
    expect(container.textContent).toMatch(/Scanner ready/)
    expect(container.querySelector('[data-testid="file-scan-install-off"]')).toBeNull()
    expect(container.querySelector('#file-scan-enabled')?.hasAttribute('disabled')).toBe(false)
    cleanup()
  })

  it('BE-03 — plain-HTTP-only sentence only where HTTPS is not inspected', async () => {
    const base = { ff_file_scan_enabled: true, clamav_up: true, scan_fail_mode: 'detect_only', install_flag_on: true }
    getScanStatus.mockResolvedValue({ ...base, https_downloads_scanned: false })
    let r = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(r.container.querySelector('[data-testid="file-scan-plain-http-only"]')).toBeTruthy()
    })
    expect(r.container.querySelector('[data-testid="file-scan-plain-http-only"]')?.textContent).toMatch(/plain-HTTP/)
    r.cleanup()

    getScanStatus.mockResolvedValue({ ...base, https_downloads_scanned: true })
    r = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(r.container.querySelector('[data-testid="file-scan-settings"]')).toBeTruthy()
    })
    expect(r.container.querySelector('[data-testid="file-scan-plain-http-only"]')).toBeNull()
    expect(r.container.textContent).not.toMatch(/plain-HTTP/)
    r.cleanup()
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
