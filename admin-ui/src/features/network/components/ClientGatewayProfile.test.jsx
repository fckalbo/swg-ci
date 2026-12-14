// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ClientGatewayProfile from './ClientGatewayProfile.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

/**
 * F-087 (persona Karim): "Client gateway" showed "Gateway hostname / IP: 127.0.0.1" with an
 * active "Save profile". 127.0.0.1 on a staff PC is the PC itself. The field must come from
 * the data address, or stay empty with a hint; never loopback.
 */
const h = vi.hoisted(() => ({ profile: null, saved: [], refuse: null }))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getClientGatewayProfile: vi.fn(async () => h.profile),
  putClientGatewayProfile: vi.fn(async (payload) => {
    if (h.refuse && payload.gateway_host === h.refuse.host) {
      // The sidecar's 422 (pydantic validator): { detail: [{ msg }] }.
      throw Object.assign(new Error('Request failed with status code 422'), {
        response: { status: 422, data: { detail: [{ type: 'value_error', loc: ['body', 'gateway_host'], msg: h.refuse.msg }] } },
      })
    }
    h.saved.push(payload)
    return { status: 'saved', ...payload }
  }),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => ({
  ...(await importOriginal()),
  useToast: () => vi.fn(),
}))

const PLACEHOLDER = {
  gateway_host: '127.0.0.1',
  http_port: 80,
  https_port: 443,
  bypass_list: ['localhost', '127.0.0.1', '*.local'],
  updated_at: null,
  suggested_gateway_host: null,
}

async function render(profile) {
  h.profile = profile
  h.saved.length = 0
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <ClientGatewayProfile hidePacExport />
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 0))
  })
  return { container, unmount: () => act(() => root.unmount()) }
}

const hostInput = (c) => c.querySelector('#gw-host')
const saveButton = (c) => [...c.querySelectorAll('button')].find((b) => /Save profile/.test(b.textContent))

async function type(input, value) {
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
    setter?.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

describe('ClientGatewayProfile: never pre-fill loopback (F-087)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('placeholder profile and no data address: empty field, a hint, Save off', async () => {
    const { container, unmount } = await render(PLACEHOLDER)
    expect(hostInput(container).value).toBe('')
    expect(container.textContent).toMatch(/data address not known/i)
    expect(saveButton(container).disabled).toBe(true)
    unmount()
  })

  it('an old sidecar that suggests loopback still gets an empty field', async () => {
    const { container, unmount } = await render({ ...PLACEHOLDER, suggested_gateway_host: '127.0.0.1' })
    expect(hostInput(container).value).toBe('')
    expect(saveButton(container).disabled).toBe(true)
    unmount()
  })

  it('placeholder profile with the data address: pre-filled from it, and says to save', async () => {
    const { container, unmount } = await render({ ...PLACEHOLDER, suggested_gateway_host: '10.213.3.15' })
    expect(hostInput(container).value).toBe('10.213.3.15')
    expect(container.textContent).toMatch(/filled in from the appliance's data address/i)
    expect(saveButton(container).disabled).toBe(false)
    await act(async () => {
      saveButton(container).click()
    })
    expect(h.saved).toHaveLength(1)
    expect(h.saved[0].gateway_host).toBe('10.213.3.15')
    unmount()
  })

  it('keeps an operator host as saved', async () => {
    const { container, unmount } = await render({
      ...PLACEHOLDER,
      gateway_host: 'swg-gw.corp.example',
      suggested_gateway_host: '10.213.3.15',
    })
    expect(hostInput(container).value).toBe('swg-gw.corp.example')
    expect(container.textContent).not.toMatch(/data address not known/i)
    expect(container.textContent).not.toMatch(/filled in from/i)
    unmount()
  })

  it.each(['127.0.0.1', '127.1.1.1', 'localhost', '0.0.0.0', '::1'])(
    'typing %s is refused with a reason',
    async (bad) => {
      const { container, unmount } = await render({ ...PLACEHOLDER, gateway_host: 'swg-gw.corp.example' })
      await type(hostInput(container), bad)
      expect(container.textContent).toMatch(/means the PC itself/i)
      expect(saveButton(container).disabled).toBe(true)
      await type(hostInput(container), '10.213.3.15')
      expect(saveButton(container).disabled).toBe(false)
      unmount()
    },
  )
})

describe('ClientGatewayProfile: the management address is refused by the sidecar (finding 19)', () => {
  afterEach(() => {
    h.refuse = null
    document.body.innerHTML = ''
  })

  it('shows the refusal once in the form and saves nothing', async () => {
    const mgmt = '198.51.100.10'
    const msg =
      'Value error, gateway_host is the management address (SWG_MGMT_IP): staff PCs use the data address as their proxy'
    h.refuse = { host: mgmt, msg }
    const { container, unmount } = await render({ ...PLACEHOLDER, gateway_host: 'swg-gw.corp.example' })
    await type(hostInput(container), mgmt)
    expect(saveButton(container).disabled).toBe(false)
    await act(async () => {
      saveButton(container).click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    expect(h.saved).toHaveLength(0)
    const shown = container.textContent.split('is the management address').length - 1
    expect(shown).toBe(1)
    expect(container.textContent).toMatch(/staff PCs use the data address/)
    expect(hostInput(container).value).toBe(mgmt)
    unmount()
  })
})
