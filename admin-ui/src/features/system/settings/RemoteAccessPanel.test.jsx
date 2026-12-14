// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import RemoteAccessPanel from './RemoteAccessPanel.jsx'

const getAdminUiScheme = vi.fn()
const putAdminUiScheme = vi.fn()

vi.mock('@/shared/lib/adminApi.js', () => ({
  getAdminUiScheme: (...args) => getAdminUiScheme(...args),
  putAdminUiScheme: (...args) => putAdminUiScheme(...args),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => ({ data: { mode: 'readonly', password_set: true } })),
    put: vi.fn(async () => ({ data: { mode: 'readonly' } })),
    post: vi.fn(async () => ({ data: { ok: true } })),
  },
}))

function renderPanel() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <RemoteAccessPanel />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, cleanup: () => root.unmount() }
}

describe('RemoteAccessPanel Admin UI HTTPS', () => {
  beforeEach(() => {
    getAdminUiScheme.mockReset()
    putAdminUiScheme.mockReset()
    getAdminUiScheme.mockResolvedValue({
      scheme: 'http',
      https_serving: false,
      https_url: 'https://192.0.2.10:8443/',
      http_url: 'http://192.0.2.10:8080/',
      cert: { present: false, source: 'missing' },
    })
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows HTTPS control and stays on HTTP when apply reports not serving', async () => {
    putAdminUiScheme.mockResolvedValue({
      ok: false,
      scheme: 'http',
      https_serving: false,
      error: 'HTTPS is not serving on management :8443',
    })
    const hrefSpy = vi.fn()
    const { container, cleanup } = renderPanel()
    await act(async () => {
      await Promise.resolve()
    })
    expect(container.textContent).toMatch(/Admin UI HTTPS/i)
    const apply = [...container.querySelectorAll('button')].find((b) => /Use HTTPS/i.test(b.textContent))
    expect(apply).toBeTruthy()
    act(() => apply.click())
    const confirm = [...document.querySelectorAll('button')].find((b) => /Use HTTPS/i.test(b.textContent) && b !== apply)
    expect(confirm).toBeTruthy()
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { assign: hrefSpy, href: 'http://192.0.2.10:8080/settings/remote-access' },
    })
    await act(async () => {
      confirm.click()
      await Promise.resolve()
    })
    expect(putAdminUiScheme.mock.calls[0][0]).toEqual({ scheme: 'https', confirm: true })
    expect(hrefSpy).not.toHaveBeenCalled()
    expect(container.textContent).toMatch(/stayed on HTTP|not serving/i)
    cleanup()
  })

  it('opens https URL after a successful confirmed apply', async () => {
    putAdminUiScheme.mockResolvedValue({
      ok: true,
      scheme: 'https',
      https_serving: true,
      https_url: 'https://192.0.2.10:8443/',
    })
    const hrefSpy = vi.fn()
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { assign: hrefSpy, href: 'http://192.0.2.10:8080/settings/remote-access' },
    })
    const { container, cleanup } = renderPanel()
    await act(async () => {
      await Promise.resolve()
    })
    const apply = [...container.querySelectorAll('button')].find((b) => /Use HTTPS/i.test(b.textContent))
    act(() => apply.click())
    const confirm = [...document.querySelectorAll('button')].find((b) => /Use HTTPS/i.test(b.textContent) && b !== apply)
    await act(async () => {
      confirm.click()
      await Promise.resolve()
    })
    expect(hrefSpy).toHaveBeenCalledWith('https://192.0.2.10:8443/')
    cleanup()
  })
})
