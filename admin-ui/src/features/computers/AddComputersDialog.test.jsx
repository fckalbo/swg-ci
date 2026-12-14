// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import AddComputersDialog from './AddComputersDialog.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const post = vi.fn()
const get = vi.fn()

const existingFleet = Array.from({ length: 5 }, (_, i) => ({
  device_id: `pc-existing-${i}`,
  hostname: `PC-${i}`,
  status: 'active',
  proxy_ok: true,
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => get(...args),
    post: (...args) => post(...args),
  },
}))

const urls = vi.hoisted(() => ({
  current: {
    enrolmentUrl: 'http://10.20.0.5:8010',
    controlPlaneUrl: 'https://10.20.0.5:8443',
    isLoading: false,
  },
}))

vi.mock('./hooks/useApplianceUrls.js', () => ({
  useApplianceUrls: () => urls.current,
}))

vi.mock('./DownloadAgentButton.jsx', () => ({
  default: () => <button type="button">Download agent</button>,
}))

function renderDialog(open = true) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const onClose = vi.fn()
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <AddComputersDialog open={open} onClose={onClose} />
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { root, qc, onClose, cleanup: () => root.unmount() }
}

async function goToCodeStep() {
  const confirm = document.body.querySelector('[data-variant="primary"]')
  expect(confirm).toBeTruthy()
  await act(async () => {
    confirm?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 20))
  })
}

describe('AddComputersDialog', () => {
  beforeEach(() => {
    get.mockResolvedValue({ data: { items: existingFleet, utilization: { active: 5, max: 50 } } })
    post.mockResolvedValue({ data: { code: 'PILOT-CODE-99', expires_at: '2026-11-10T00:00:00Z', kind: 'single' } })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('shows enrolment URL from config on code step', async () => {
    renderDialog()
    await goToCodeStep()
    expect(document.body.textContent).toContain('PILOT-CODE-99')
    expect(document.body.textContent).toContain('http://10.20.0.5:8010')
  })

  it('names the programs and the exact enrol command with the data address (F-087)', async () => {
    renderDialog()
    await goToCodeStep()
    const text = document.body.textContent
    expect(text).toContain('Install-SWG-Agent.bat')
    expect(text).toContain('Enroll-SWG-Agent.bat PILOT-CODE-99 http://10.20.0.5:8010')
    expect(text).toContain('10.20.0.5')
    expect(text).toContain('Download agent')
    expect(text).not.toMatch(/not PAC/i)
  })

  it('without a data address it says what to set, and never shows a loopback address (F-087)', async () => {
    urls.current = { enrolmentUrl: '', controlPlaneUrl: '', isLoading: false }
    renderDialog()
    await goToCodeStep()
    const text = document.body.textContent
    expect(text).toContain('PILOT-CODE-99')
    expect(text).not.toContain('127.0.0.1')
    expect(text).not.toContain('Enroll-SWG-Agent.bat PILOT-CODE-99 http')
    expect(text).toMatch(/data address/i)
    expect(text).toMatch(/System › Network/)
    urls.current = { enrolmentUrl: 'http://10.20.0.5:8010', controlPlaneUrl: 'https://10.20.0.5:8443', isLoading: false }
  })

  it('shows waiting copy when fleet already has PCs after code generation', async () => {
    renderDialog()
    await goToCodeStep()
    expect(document.body.textContent).toContain('Waiting for the first PC')
    expect(document.body.textContent).not.toContain('New computer enrolled')
  })

  it('shows first-seen when a new device_id appears after the baseline snapshot', async () => {
    const { qc } = renderDialog()
    await goToCodeStep()
    expect(document.body.textContent).toContain('Waiting for the first PC')

    get.mockResolvedValue({
      data: {
        items: [...existingFleet, { device_id: 'pc-brand-new', hostname: 'NEW-PC', status: 'active', proxy_ok: true }],
        utilization: { active: 6, max: 50 },
      },
    })

    await act(async () => {
      await qc.invalidateQueries({ queryKey: ['admin-endpoints', 'live', 'add-dialog'] })
      await new Promise((r) => setTimeout(r, 50))
    })

    expect(document.body.textContent).toContain('New computer enrolled')
    expect(document.body.textContent).not.toContain('Waiting for the first PC')
  })
})
