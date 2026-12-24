// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

// W9-4 ruling R3b item 4: group-to-role mapping for the company provider. Brokered rows read
// `<alias>/<group>`; a brokered group can get any console role except superadmin (Q3); the
// role list stays ROLE_OPTIONS (CONSOLE_ROLES), nothing new.

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({ broker: null, calls: [] }))

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => () => {},
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/admin/identity/broker') return { data: hoisted.broker }
      return {
        data: {
          mappings: [
            { group: 'SOC-Analysts', role: 'soc_analyst' },
            { group: 'SOC', role: 'soc_analyst', provider: 'corp-idp', label: 'corp-idp/SOC' },
          ],
          superadmin_mappings: [{ group: 'BreakGlass', role: 'superadmin' }],
          effect: 'next_sign_in',
        },
      }
    }),
    put: vi.fn(async (url, body) => {
      hoisted.calls.push(['PUT', url, body])
      return { data: { ok: true } }
    }),
    delete: vi.fn(async (url, opts) => {
      hoisted.calls.push(['DELETE', url, opts?.data])
      return { data: { ok: true } }
    }),
  },
}))

const { ConsoleRolesPanel } = await import('./ConsoleRolesPanel.jsx')

const BROKER = { sso_enabled: true, configured: true, alias: 'corp-idp', display_name: 'Corp' }

function setValue(el, value) {
  const proto = el.tagName === 'SELECT' ? window.HTMLSelectElement.prototype : window.HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }))
  })
}

async function flush(n = 15) {
  for (let i = 0; i < n; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe('ConsoleRolesPanel: company sign-in groups (W9-4)', () => {
  let host
  let root

  beforeEach(() => {
    hoisted.calls.length = 0
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  async function render(broker) {
    hoisted.broker = broker
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <ConsoleRolesPanel />
        </QueryClientProvider>,
      )
    })
    await flush()
  }

  const source = () => host.querySelector('#console-role-source')
  const roleOptions = () => [...host.querySelectorAll('#console-role-role option')].map((o) => o.value)

  it('shows a brokered row as <alias>/<group>', async () => {
    await render(BROKER)
    expect(host.textContent).toContain('corp-idp/SOC')
  })

  it('maps a provider group without superadmin, sending the provider', async () => {
    await render(BROKER)
    expect(source()).toBeTruthy()
    expect([...source().querySelectorAll('option')].map((o) => o.value)).toEqual(['', 'corp-idp'])
    expect(roleOptions()).toContain('superadmin')
    setValue(source(), 'corp-idp')
    expect(roleOptions()).toEqual(['auditor', 'helpdesk', 'soc_analyst', 'policy_editor', 'admin'])
    setValue(host.querySelector('#console-role-group'), 'Engineers')
    setValue(host.querySelector('#console-role-role'), 'admin')
    await act(async () => {
      ;[...host.querySelectorAll('button')].find((b) => b.dataset.testid === 'console-role-add').click()
    })
    await flush()
    expect(hoisted.calls).toContainEqual([
      'PUT',
      '/api/v1/admin/identity/console-role-map',
      { group: 'Engineers', role: 'admin', confirm_superadmin: false, provider: 'corp-idp' },
    ])
  })

  it('a superadmin choice is dropped when the source becomes the provider', async () => {
    await render(BROKER)
    setValue(host.querySelector('#console-role-role'), 'superadmin')
    setValue(source(), 'corp-idp')
    expect(host.querySelector('#console-role-role').value).not.toBe('superadmin')
  })

  it('removes a brokered row with its provider', async () => {
    await render(BROKER)
    const row = [...host.querySelectorAll('tr')].find((r) => r.textContent.includes('corp-idp/SOC'))
    await act(async () => {
      row.querySelector('button').click()
    })
    await flush()
    expect(hoisted.calls).toContainEqual(['DELETE', '/api/v1/admin/identity/console-role-map', { group: 'SOC', provider: 'corp-idp' }])
  })

  it('without a company provider: no source choice, and local rows carry no provider', async () => {
    await render({ sso_enabled: true, configured: false })
    expect(source()).toBeNull()
    setValue(host.querySelector('#console-role-group'), 'Helpdesk')
    setValue(host.querySelector('#console-role-role'), 'helpdesk')
    await act(async () => {
      ;[...host.querySelectorAll('button')].find((b) => b.dataset.testid === 'console-role-add').click()
    })
    await flush()
    const put = hoisted.calls.find((c) => c[0] === 'PUT')
    expect(put[2]).toEqual({ group: 'Helpdesk', role: 'helpdesk', confirm_superadmin: false })
    const local = [...host.querySelectorAll('tr')].find((r) => r.textContent.includes('SOC-Analysts'))
    await act(async () => {
      local.querySelector('button').click()
    })
    await flush()
    expect(hoisted.calls).toContainEqual(['DELETE', '/api/v1/admin/identity/console-role-map', { group: 'SOC-Analysts' }])
  })
})
