// @vitest-environment happy-dom
// BE-03 round 4: the File scanning form never offers Save (or shows a switch state) that differs
// from the stored setting before the admin edits, and the fail-mode radios lock while the install
// flag is off (a save would only get 409).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import FileScanningPage from './FileScanningPage.jsx'

const { getScanStatus, putScanSettings, toggleRenders, saveRenders } = vi.hoisted(() => ({
  getScanStatus: vi.fn(),
  putScanSettings: vi.fn(),
  toggleRenders: /** @type {boolean[]} */ ([]),
  saveRenders: /** @type {{ disabled: boolean, onClick: () => void }[]} */ ([]),
}))

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isSuperadmin: true }) }))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => ({
  ...(await importOriginal()),
  getScanStatus,
  putScanSettings,
  postScanFile: vi.fn(),
}))

// Record every state the switch and the Save button are rendered with (each render, not only the
// last one the DOM keeps), delegating to the real components.
vi.mock('@/components/ksar/Toggle.jsx', async (importOriginal) => {
  const real = await importOriginal()
  return {
    ...real,
    Toggle: (props) => {
      if (props.id === 'file-scan-enabled') toggleRenders.push(Boolean(props.checked))
      return real.Toggle(props)
    },
  }
})
vi.mock('@/components/ksar/Button.jsx', async (importOriginal) => {
  const real = await importOriginal()
  return {
    ...real,
    Button: (props) => {
      if (props.children === 'Save') saveRenders.push({ disabled: Boolean(props.disabled), onClick: props.onClick })
      return real.Button(props)
    },
  }
})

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
  return { container, cleanup: () => act(() => root.unmount()) }
}

const STORED_ON_BLOCK = {
  ff_file_scan_enabled: true,
  scanning_active: true,
  clamav_up: true,
  scan_fail_mode: 'block',
  install_flag_on: true,
  admin_switch_on: true,
  off_reason: null,
  https_downloads_scanned: true,
}

describe('File scanning form, first render (BE-03 r4)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    toggleRenders.length = 0
    saveRenders.length = 0
    putScanSettings.mockResolvedValue({ enabled: false, mode: 'detect_only' })
  })
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('never offers Save or a wrong switch state before the admin edits; clicking Save sends nothing', async () => {
    getScanStatus.mockResolvedValue(STORED_ON_BLOCK)
    const { container, cleanup } = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-settings"]')).toBeTruthy()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
    // Click Save as it was rendered on the first render (enabled or not) and as it is now.
    await act(async () => {
      for (const r of saveRenders) if (!r.disabled) r.onClick()
      const btn = [...container.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Save')
      btn?.click()
      await new Promise((r) => setTimeout(r, 20))
    })
    expect(putScanSettings).not.toHaveBeenCalled()
    expect(saveRenders.length).toBeGreaterThan(0)
    expect(saveRenders.filter((r) => !r.disabled)).toEqual([])
    expect(toggleRenders.length).toBeGreaterThan(0)
    expect(toggleRenders.every((c) => c === true)).toBe(true)
    expect(container.querySelector('#file-scan-enabled')?.getAttribute('aria-checked')).toBe('true')
    cleanup()
  })

  it('install flag off with the stored switch on: fail-mode radios locked, with the reason beside them', async () => {
    getScanStatus.mockResolvedValue({
      ...STORED_ON_BLOCK,
      ff_file_scan_enabled: false,
      scanning_active: false,
      install_flag_on: false,
      off_reason: 'install_flag_off',
    })
    const { container, cleanup } = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-settings"]')).toBeTruthy()
    })
    const fieldset = container.querySelector('[data-testid="file-scan-settings"] fieldset')
    expect(fieldset?.hasAttribute('disabled')).toBe(true)
    const why = container.querySelector('[data-testid="file-scan-mode-locked"]')
    expect(why?.textContent).toMatch(/FF_FILE_SCAN_ENABLED=1/)
    expect(putScanSettings).not.toHaveBeenCalled()
    cleanup()
  })

  it('install flag on: the radios stay editable and no lock note shows', async () => {
    getScanStatus.mockResolvedValue(STORED_ON_BLOCK)
    const { container, cleanup } = render(<FileScanningPage />)
    await vi.waitFor(() => {
      expect(container.querySelector('[data-testid="file-scan-settings"]')).toBeTruthy()
    })
    const fieldset = container.querySelector('[data-testid="file-scan-settings"] fieldset')
    expect(fieldset?.hasAttribute('disabled')).toBe(false)
    expect(container.querySelector('[data-testid="file-scan-mode-locked"]')).toBeNull()
    cleanup()
  })
})
