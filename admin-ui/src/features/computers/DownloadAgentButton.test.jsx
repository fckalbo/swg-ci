// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import DownloadAgentButton from './DownloadAgentButton.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({
  auth: { isAdmin: true, isSuperadmin: false },
  info: null,
  infoError: null,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

const get = vi.fn(async (url) => {
  if (url === '/admin/endpoints/windows-agent') {
    if (h.infoError) throw h.infoError
    return { data: h.info }
  }
  throw new Error(`unexpected GET ${url}`)
})

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: (...args) => get(...args) },
}))

async function render() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <DownloadAgentButton />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 0))
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

const button = (container) => [...container.querySelectorAll('button')].find((b) => b.textContent.includes('Download agent'))

const READY = {
  available: true,
  ca_available: true,
  reason: '',
  message: '',
  download_filename: 'SWG-Agent-Windows.zip',
  os: 'windows',
}

describe('DownloadAgentButton (F-082 bundle CA, F-085 Lite)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.auth = { isAdmin: true, isSuperadmin: false }
    h.info = null
    h.infoError = null
    get.mockClear()
  })

  it('is enabled when the bundle and the appliance CA are both there', async () => {
    h.info = READY
    const { container, cleanup } = await render()
    expect(button(container).disabled).toBe(false)
    cleanup()
  })

  it('is disabled with its reason when the appliance CA is missing', async () => {
    h.info = {
      ...READY,
      available: false,
      ca_available: false,
      reason: 'ca_missing',
      message: 'Cannot build the Windows agent bundle: the appliance CA /certs/ca.crt is missing.',
    }
    const { container, cleanup } = await render()
    expect(button(container).disabled).toBe(true)
    expect(container.textContent).toMatch(/certificate authority/i)
    expect(container.textContent).toMatch(/Certificates/)
    cleanup()
  })

  it('is disabled with its reason on Lite, where no bundle ships', async () => {
    h.info = {
      available: false,
      ca_available: true,
      reason: 'no_bundle',
      message: 'Set SWG_AGENT_WINDOWS_DIR to dist/SWG-Agent-Windows on the appliance host.',
      files: [],
      os: 'windows',
    }
    const { container, cleanup } = await render()
    expect(button(container).disabled).toBe(true)
    expect(container.textContent).toMatch(/not included/i)
    cleanup()
  })

  it('an older sidecar without reason or ca_available still disables on available=false', async () => {
    h.info = { available: false, message: 'Missing required files: ca.crt.' }
    const { container, cleanup } = await render()
    expect(button(container).disabled).toBe(true)
    expect(container.textContent).toMatch(/cannot be downloaded/i)
    cleanup()
  })

  it('available=true but ca_available=false is still disabled', async () => {
    h.info = { ...READY, ca_available: false, reason: 'ca_missing' }
    const { container, cleanup } = await render()
    expect(button(container).disabled).toBe(true)
    cleanup()
  })

  it('says it could not check when the info call fails', async () => {
    h.infoError = new Error('Request failed with status code 500')
    const { container, cleanup } = await render()
    expect(button(container).disabled).toBe(true)
    expect(container.textContent).toMatch(/could not check/i)
    cleanup()
  })

  it.each([
    ['auditor', { isAdmin: false, isSuperadmin: false }],
    ['policy editor', { isAdmin: false, isSuperadmin: false }],
  ])('is not shown to the %s, who cannot download', async (_role, auth) => {
    h.auth = auth
    h.info = READY
    const { container, cleanup } = await render()
    expect(button(container)).toBeUndefined()
    expect(get).not.toHaveBeenCalled()
    cleanup()
  })
})
