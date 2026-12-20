// @vitest-environment happy-dom
// F4: the Directory form sends a groups search base, keeps one read from the appliance, and says when
// Active Directory groups are not imported yet (no group mapper on the federation).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { getLdapFederation, postLdapFederation } from '@/shared/lib/adminApi.js'
import ConnectionPanel from './ConnectionPanel.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/shared/lib/adminApi.js', () => ({
  getLdapFederation: vi.fn(),
  postLdapFederation: vi.fn(async () => ({ status: 'saved' })),
  postLdapTest: vi.fn(async () => ({ ok: true })),
}))

vi.mock('@/shared/config/oidc.js', () => ({
  loadSignInOptions: vi.fn(async () => ({ sso_enabled: true })),
}))

const SERVER = {
  configured: true,
  status: 'Active',
  connection_url: 'ldap://dc01.corp.example:389',
  bind_dn: 'CN=svc-sso,CN=Users,DC=corp,DC=example',
  users_dn: 'DC=corp,DC=example',
  user_object_class: 'user',
  username_ldap_attribute: 'sAMAccountName',
  use_start_tls: false,
}

async function renderPanel() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <ConnectionPanel />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 30))
  })
  return { container, cleanup: () => { root.unmount(); container.remove() } }
}

async function typeInto(input, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set
  await act(async () => {
    setter.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

async function clickSave(container) {
  const save = [...container.querySelectorAll('button')].find((b) => /^save$/i.test((b.textContent || '').trim()))
  expect(save, 'Save button').toBeTruthy()
  await act(async () => {
    save.click()
    await new Promise((r) => setTimeout(r, 30))
  })
}

describe('Directory form: directory groups (F4)', () => {
  beforeEach(() => {
    vi.mocked(postLdapFederation).mockClear()
  })
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('warns when the saved federation has no group mapper yet', async () => {
    vi.mocked(getLdapFederation).mockResolvedValue({ ...SERVER, groups_dn: '', groups_mapper: 'missing' })
    const { container, cleanup } = await renderPanel()
    const notice = container.querySelector('[data-testid="directory-groups-missing"]')
    expect(notice).toBeTruthy()
    expect(notice.textContent).toMatch(/not imported yet/i)
    cleanup()
  })

  it('does not warn once groups are imported', async () => {
    vi.mocked(getLdapFederation).mockResolvedValue({ ...SERVER, groups_dn: 'DC=corp,DC=example', groups_mapper: 'present' })
    const { container, cleanup } = await renderPanel()
    expect(container.querySelector('[data-testid="directory-groups-missing"]')).toBeNull()
    cleanup()
  })

  it('saves the whole domain as groups base when none is set', async () => {
    vi.mocked(getLdapFederation).mockResolvedValue({ ...SERVER, groups_dn: '', groups_mapper: 'missing' })
    const { container, cleanup } = await renderPanel()
    await clickSave(container)
    expect(postLdapFederation).toHaveBeenCalledTimes(1)
    expect(vi.mocked(postLdapFederation).mock.calls[0][0].groups_dn).toBe('DC=corp,DC=example')
    cleanup()
  })

  it('keeps a groups base read from the appliance, and a new domain resets it', async () => {
    vi.mocked(getLdapFederation).mockResolvedValue({
      ...SERVER,
      groups_dn: 'OU=Groups,DC=corp,DC=example',
      groups_mapper: 'present',
    })
    const { container, cleanup } = await renderPanel()
    await clickSave(container)
    expect(vi.mocked(postLdapFederation).mock.calls[0][0].groups_dn).toBe('OU=Groups,DC=corp,DC=example')

    await typeInto(container.querySelector('#ad-domain'), 'branch.example')
    await clickSave(container)
    expect(vi.mocked(postLdapFederation).mock.calls[1][0].groups_dn).toBe('DC=branch,DC=example')
    cleanup()
  })

  it('says next to the groups search base that roles go by group name (W5F-DIR)', async () => {
    vi.mocked(getLdapFederation).mockResolvedValue({ ...SERVER, groups_dn: '', groups_mapper: 'present' })
    const { container, cleanup } = await renderPanel()
    const advanced = [...container.querySelectorAll('button')].find((b) => /advanced ldap/i.test(b.textContent || ''))
    await act(async () => {
      advanced.click()
    })
    const input = container.querySelector('#groups-dn')
    const hint = container.querySelector(`#${input.getAttribute('aria-describedby')}`)
    expect(hint.textContent).toMatch(/Leave blank to search the whole domain/)
    expect(hint.textContent).toMatch(/by group name/i)
    expect(hint.textContent).toMatch(/only your directory admins can change/i)
    cleanup()
  })
})
