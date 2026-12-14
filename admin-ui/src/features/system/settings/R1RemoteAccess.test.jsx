// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import RemoteAccessPanel from './RemoteAccessPanel.jsx'
import { pickBundleFiles, validAdminName } from './R1RemoteAccess.jsx'

const getAdminUiScheme = vi.fn()
const putAdminUiScheme = vi.fn()
const putAdminUiName = vi.fn()
const postSupportBundle = vi.fn()
const apiGet = vi.fn()
const apiPut = vi.fn()
const auth = { isAdmin: true, isSuperadmin: true }

vi.mock('@/shared/lib/adminApi.js', () => ({
  getAdminUiScheme: (...args) => getAdminUiScheme(...args),
  putAdminUiScheme: (...args) => putAdminUiScheme(...args),
  putAdminUiName: (...args) => putAdminUiName(...args),
  postSupportBundle: (...args) => postSupportBundle(...args),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => apiGet(...args),
    put: (...args) => apiPut(...args),
    post: vi.fn(),
  },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ hydrated: true, ...auth }),
}))

const R1_STATUS = {
  profile: 'r1',
  scheme: 'https',
  https_only: true,
  hatch_supported: false,
  https_serving: true,
  https_url: 'https://10.0.2.15:8443/',
  admin_name: '',
  mgmt_ip: '10.0.2.15',
  cert: { present: true, source: 'ca-issued', days_left: 88.5 },
  name_change: { running: false },
}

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
  return { container, cleanup: () => root.unmount() }
}

async function flush() {
  for (let i = 0; i < 5; i += 1) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
  }
}

function button(re) {
  return [...document.querySelectorAll('button')].find((b) => re.test(b.textContent))
}

function typeInto(input, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set
  act(() => {
    setter.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

describe('validAdminName', () => {
  it('matches the appliance rule', () => {
    for (const ok of ['', 'swg', 'swg.example.com', 'SWG-1.corp.', 'a'.repeat(63)]) expect(validAdminName(ok)).toBe(true)
    for (const bad of ['-swg', 'swg-', 'a b', 'a..b', 'a_b', 'a'.repeat(64), `${'a.'.repeat(127)}ab`]) {
      expect(validAdminName(bad)).toBe(false)
    }
  })
})

describe('pickBundleFiles', () => {
  const file = (name, size = 10) => ({ name, size })
  it('takes exactly one .json and one .sig', () => {
    const r = pickBundleFiles([file('case.sig'), file('case.JSON')])
    expect(r.json.name).toBe('case.JSON')
    expect(r.sig.name).toBe('case.sig')
    expect(pickBundleFiles([file('a.json')]).error).toBe('settingsRemote.r1.bundlePickTwo')
    expect(pickBundleFiles([file('a.json'), file('b.json')]).error).toBe('settingsRemote.r1.bundlePickTwo')
    expect(pickBundleFiles([file('a.json'), file('a.sig'), file('x.txt')]).error).toBe('settingsRemote.r1.bundlePickTwo')
    expect(pickBundleFiles([file('a.json', 9000), file('a.sig')]).error).toBe('settingsRemote.r1.bundleTooLarge')
  })
})

describe('RemoteAccessPanel on R1', () => {
  beforeEach(() => {
    auth.isSuperadmin = true
    getAdminUiScheme.mockReset().mockResolvedValue(R1_STATUS)
    putAdminUiName.mockReset()
    postSupportBundle.mockReset()
    apiGet.mockReset().mockResolvedValue({
      data: { profile: 'r1', mode: 'off', open: false, password_supported: false, appliance_id: '3f0c6a8e-0000-4000-8000-000000000001' },
    })
    apiPut.mockReset()
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows HTTPS only, no HTTP hatch, no SSH modes and no password card', async () => {
    const { container, cleanup } = renderPanel()
    await flush()
    expect(container.textContent).toMatch(/Admin UI address/)
    expect(container.textContent).toMatch(/https:\/\/10\.0\.2\.15:8443\//)
    expect(container.textContent).toMatch(/Closed\. SSH is off\./)
    expect(container.textContent).toMatch(/Appliance ID: 3f0c6a8e/)
    expect(button(/Open HTTP hatch/i)).toBeFalsy()
    expect(button(/Use HTTPS/i)).toBeFalsy()
    expect(button(/Read-only ops/i)).toBeFalsy()
    expect(button(/Rotate password/i)).toBeFalsy()
    expect(button(/Close support access now/i)).toBeFalsy()
    cleanup()
  })

  it('applies a new name after confirmation and offers the new address', async () => {
    putAdminUiName.mockResolvedValue({ accepted: true, changed: true, admin_name: 'swg.example.com', https_url: 'https://swg.example.com:8443/' })
    const { container, cleanup } = renderPanel()
    await flush()
    const apply = button(/^Apply name$/)
    expect(apply.disabled).toBe(true) // unchanged
    typeInto(container.querySelector('#r1-admin-name'), 'bad name')
    expect(container.textContent).toMatch(/Use letters, digits and hyphens/)
    expect(button(/^Apply name$/).disabled).toBe(true)
    typeInto(container.querySelector('#r1-admin-name'), 'SWG.example.com')
    act(() => button(/^Apply name$/).click())
    expect(document.body.textContent).toMatch(/move to swg\.example\.com/)
    const confirm = [...document.querySelectorAll('button')].filter((b) => /^Apply name$/.test(b.textContent)).at(-1)
    await act(async () => {
      confirm.click()
      await Promise.resolve()
    })
    await flush()
    expect(putAdminUiName).toHaveBeenCalledWith('swg.example.com')
    expect(container.textContent).toMatch(/sign in at https:\/\/swg\.example\.com:8443\//)
    expect(button(/Open the new address/)).toBeTruthy()
    cleanup()
  })

  it('lets only a superadmin change the name', async () => {
    auth.isSuperadmin = false
    const { container, cleanup } = renderPanel()
    await flush()
    expect(container.querySelector('#r1-admin-name').disabled).toBe(true)
    expect(container.textContent).toMatch(/Only a superadmin/)
    cleanup()
  })

  it('shows an open support window and closes it', async () => {
    apiGet.mockResolvedValue({
      data: { profile: 'r1', mode: 'breakglass', open: true, breakglass_expires_at: '2026-11-24T18:00:00Z', case_id: 'SUP-7' },
    })
    apiPut.mockResolvedValue({ data: { profile: 'r1', mode: 'off', open: false } })
    const { container, cleanup } = renderPanel()
    await flush()
    expect(container.textContent).toMatch(/Open until 2026-11-24T18:00:00Z \(support case SUP-7\)/)
    act(() => button(/Close support access now/).click())
    const confirm = [...document.querySelectorAll('button')].filter((b) => /Close support access now/.test(b.textContent)).at(-1)
    await act(async () => {
      confirm.click()
      await Promise.resolve()
    })
    await flush()
    expect(apiPut).toHaveBeenCalledWith('/admin/preferences/ssh', { mode: 'off' })
    cleanup()
  })

  it('uploads a support bundle after confirmation', async () => {
    postSupportBundle.mockResolvedValue({ profile: 'r1', mode: 'breakglass', open: true })
    const { container, cleanup } = renderPanel()
    await flush()
    const input = container.querySelector('#r1-support-bundle')
    expect(input).toBeTruthy()
    expect(button(/^Open support access$/).disabled).toBe(true)
    const files = [new File(['{"version":1}'], 'case42.json'), new File(['c2ln'], 'case42.sig')]
    Object.defineProperty(input, 'files', { value: files, configurable: true })
    act(() => input.dispatchEvent(new Event('change', { bubbles: true })))
    expect(container.textContent).toMatch(/Selected: case42\.json and case42\.sig/)
    act(() => button(/^Open support access$/).click())
    expect(document.body.textContent).toMatch(/SSH on 10\.0\.2\.15/)
    const confirm = [...document.querySelectorAll('button')].filter((b) => /^Open support access$/.test(b.textContent)).at(-1)
    await act(async () => {
      confirm.click()
      await Promise.resolve()
    })
    await flush()
    expect(postSupportBundle).toHaveBeenCalledWith('{"version":1}', 'c2ln')
    cleanup()
  })

  it('does not let an admin upload a bundle', async () => {
    auth.isSuperadmin = false
    const { container, cleanup } = renderPanel()
    await flush()
    expect(container.querySelector('#r1-support-bundle').disabled).toBe(true)
    expect(container.textContent).toMatch(/Only a superadmin can open support access/)
    cleanup()
  })
})
