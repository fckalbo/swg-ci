// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import LinuxAgentNote from './LinuxAgentNote.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({ info: null, infoError: null }))

const get = vi.fn(async (url) => {
  if (url === '/admin/endpoints/linux-agent') {
    if (h.infoError) throw h.infoError
    return { data: h.info }
  }
  throw new Error(`unexpected GET ${url}`)
})

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: (...args) => get(...args) },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAdmin: true, roles: ['admin'] }),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => () => {},
}))

async function render() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <LinuxAgentNote />
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 0))
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

// W7-LINUX P1a: no Linux download in the console until the appliance's release flag says the
// Linux agent passed its proof; until then, and whenever that cannot be checked, it says so.
describe('LinuxAgentNote', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.info = null
    h.infoError = null
    get.mockClear()
  })

  it('says the Linux agent is not available while the release flag is off', async () => {
    h.info = { available: false, released: false, reason: 'not_released', os: 'linux' }
    const { container, cleanup } = await render()
    expect(container.textContent).toContain('Linux agent: not available yet')
    expect(container.querySelector('button')).toBeNull()
    expect(container.querySelector('a')).toBeNull()
    cleanup()
  })

  it('says so when an older appliance does not report the flag', async () => {
    h.info = { available: true, os: 'linux', download_filename: 'SWG-Agent-Linux.zip' }
    const { container, cleanup } = await render()
    expect(container.textContent).toContain('Linux agent: not available yet')
    cleanup()
  })

  it('says so when the appliance cannot be asked', async () => {
    h.infoError = new Error('Request failed with status code 403')
    const { container, cleanup } = await render()
    expect(container.textContent).toContain('Linux agent: not available yet')
    cleanup()
  })

  it('is gone once the release flag says the Linux agent is proven', async () => {
    h.info = { available: true, released: true, os: 'linux' }
    const { container, cleanup } = await render()
    expect(container.textContent).not.toContain('not available yet')
    cleanup()
  })

  // W7-LINUX L7 (row 24): once released, an admin downloads this appliance's Linux bundle (generic
  // .deb + pin file + per-appliance .deb) from the console; a refusal says why.
  it('offers the Linux bundle once released, and says why when it cannot be built', async () => {
    h.info = { available: true, released: true, reason: '', os: 'linux', download_filename: 'SWG-Agent-Linux.zip' }
    let r = await render()
    const button = r.container.querySelector('button')
    expect(button).not.toBeNull()
    expect(button.disabled).toBe(false)
    expect(r.container.textContent).toContain('Linux (.deb)')
    r.cleanup()
    document.body.innerHTML = ''

    h.info = { available: false, released: true, reason: 'no_data_address', os: 'linux', message: 'data address is not set' }
    r = await render()
    expect(r.container.querySelector('button').disabled).toBe(true)
    expect(r.container.textContent).toContain('data address')
    r.cleanup()
  })
})
