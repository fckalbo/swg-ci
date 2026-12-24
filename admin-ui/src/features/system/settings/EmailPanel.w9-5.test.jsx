// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { buttonsNamed, click, mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-5 phase 2, design §5 (relay mail). The password is never shown back: the card shows only
 * whether one is set, with a Replace action (and Remove when one is set). With Security "None" a user
 * name or a new password would cross the network in clear: the card says so and does not send the
 * save (the server refuses it too, 422; on send it is clear_login_refused). The pin's send reasons
 * have their own phrases in the delivery log.
 */

const h = vi.hoisted(() => ({ roles: ['superadmin'], settings: null, deliveries: [], calls: [] }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: h.roles, ...flags(h.roles) }) }
})
vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => ({ isModuleOn: () => true, moduleState: () => 'on' }),
}))
vi.mock('@/components/ksar/ToastProvider.jsx', () => ({ useToast: () => () => {} }))
vi.mock('./M365Sync.jsx', () => ({ default: () => null }))
vi.mock('@/shared/lib/api.js', () => {
  const route = async (method, url, body) => {
    h.calls.push({ method, url, body })
    if (method === 'GET' && url === '/admin/mail/status') return { data: { enabled: true, settings: h.settings } }
    if (method === 'GET' && url === '/admin/mail/deliveries') return { data: { items: h.deliveries } }
    if (method === 'PUT' && url === '/admin/mail/settings') return { data: h.settings }
    throw new Error(`unexpected ${method} ${url}`)
  }
  return {
    api: {
      get: vi.fn((url) => route('GET', url)),
      post: vi.fn((url, body) => route('POST', url, body)),
      put: vi.fn((url, body) => route('PUT', url, body)),
      delete: vi.fn((url) => route('DELETE', url)),
    },
  }
})

const { default: EmailPanel } = await import('./EmailPanel.jsx')

const M = en.mailSettings
const esc = (v) => String(v ?? '\u0000missing').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const exact = (v) => new RegExp(`^${esc(v)}$`)
const SETTINGS = {
  host: 'smtp.example.com',
  port: 587,
  security: 'starttls',
  username: 'alerts',
  from_addr: 'alerts@company.example',
  password_set: true,
  configured: true,
}

beforeEach(() => {
  h.roles = ['superadmin']
  h.settings = { ...SETTINGS }
  h.deliveries = []
  h.calls = []
})
afterEach(() => {
  document.body.innerHTML = ''
})

async function open(settings = SETTINGS, roles = ['superadmin']) {
  h.settings = { ...settings }
  h.roles = roles
  const m = await mountForTest(<EmailPanel />)
  await settle(5)
  return m
}
const pwState = (host) => host.querySelector('[data-password-state]')
const pwInput = (host) => host.querySelector('input[type="password"]')
const saveBtn = (host) => buttonsNamed(host, exact(en.notifPrefs.save))[0]
const puts = () => h.calls.filter((c) => c.method === 'PUT')

describe('W9-5 relay mail: the password is never shown back', () => {
  it('a saved password shows "set" and no password field until Replace is chosen', async () => {
    const { host } = await open()
    expect(pwState(host).getAttribute('data-password-state')).toBe('set')
    expect(pwState(host).textContent).toContain(M.passwordSet)
    expect(pwInput(host)).toBeNull()
    expect(buttonsNamed(host, exact(M.passwordReplace))).toHaveLength(1)
    expect(buttonsNamed(host, exact(M.passwordRemove))).toHaveLength(1)
  })

  it('no password shows "not set" and offers to set one (no Remove)', async () => {
    const { host } = await open({ ...SETTINGS, password_set: false })
    expect(pwState(host).getAttribute('data-password-state')).toBe('not-set')
    expect(pwState(host).textContent).toContain(M.passwordNotSet)
    expect(buttonsNamed(host, exact(M.passwordRemove))).toHaveLength(0)
  })

  it('saving without touching the password sends no password field', async () => {
    const { host } = await open()
    await typeInto(host.querySelector('#ms-host'), 'relay.example.com')
    await click(saveBtn(host))
    await settle(4)
    expect(puts()).toHaveLength(1)
    expect('password' in puts()[0].body).toBe(false)
  })

  it('Replace opens an empty field; the new password is sent once and the field is gone after save', async () => {
    const { host } = await open()
    await click(buttonsNamed(host, exact(M.passwordReplace))[0])
    await settle(1)
    expect(pwInput(host).value).toBe('')
    expect(pwInput(host).getAttribute('autocomplete')).toBe('new-password')
    await typeInto(pwInput(host), 'n3w-secret')
    await click(saveBtn(host))
    await settle(4)
    expect(puts()[0].body.password).toBe('n3w-secret')
    expect(pwInput(host)).toBeNull()
    expect(host.innerHTML).not.toContain('n3w-secret')
  })

  it('Cancel on Replace sends no password', async () => {
    const { host } = await open()
    await click(buttonsNamed(host, exact(M.passwordReplace))[0])
    await settle(1)
    await typeInto(pwInput(host), 'typo')
    await click(buttonsNamed(host, exact(M.passwordCancel))[0])
    await settle(1)
    await typeInto(host.querySelector('#ms-host'), 'relay.example.com')
    await click(saveBtn(host))
    await settle(4)
    expect('password' in puts()[0].body).toBe(false)
  })

  it('Remove clears the stored password on save (empty password)', async () => {
    const { host } = await open()
    await click(buttonsNamed(host, exact(M.passwordRemove))[0])
    await settle(1)
    expect(host.textContent).toContain(M.passwordWillRemove)
    await click(saveBtn(host))
    await settle(4)
    expect(puts()[0].body.password).toBe('')
  })

  it('an admin sees the state only (no Replace, no Remove)', async () => {
    const { host } = await open(SETTINGS, ['admin'])
    expect(pwState(host).textContent).toContain(M.passwordSet)
    expect(buttonsNamed(host, new RegExp(`${esc(M.passwordReplace)}|${esc(M.passwordRemove)}`))).toHaveLength(0)
  })
})

describe('W9-5 relay mail: no password in clear (§5.1)', () => {
  it('Security None with a user name: the card says why and does not send the save', async () => {
    const { host } = await open({ ...SETTINGS, security: 'none', port: 25 })
    expect(host.textContent).toContain(M.clearLogin)
    expect(saveBtn(host).disabled).toBe(true)
  })

  it('Security None without a login is allowed (a lab relay)', async () => {
    const { host } = await open({ ...SETTINGS, security: 'none', port: 25, username: '', password_set: false })
    expect(host.textContent).not.toContain(M.clearLogin)
    await typeInto(host.querySelector('#ms-host'), 'mailpit.example.com')
    await click(saveBtn(host))
    await settle(4)
    expect(puts()).toHaveLength(1)
  })

  it('Security None with a new password typed is also refused before sending', async () => {
    const { host } = await open({ ...SETTINGS, security: 'none', port: 25, username: '', password_set: false })
    await click(buttonsNamed(host, exact(M.passwordReplace))[0])
    await settle(1)
    await typeInto(pwInput(host), 'secret')
    expect(host.textContent).toContain(M.clearLogin)
    expect(saveBtn(host).disabled).toBe(true)
  })
})

describe('W9-5 relay mail: send reasons in the delivery log', () => {
  it.each(['clear_login_refused', 'address_refused', 'own_addresses_unknown', 'cannot_resolve'])('%s has a phrase', async (code) => {
    expect(typeof M.reason[code], code).toBe('string')
    h.deliveries = [{ id: 'd1', to: ['ops@company.example'], subject: 'Test', status: 'failed', reason: code, created_at: '2026-12-24T10:00:00Z' }]
    const { host } = await open()
    expect(host.textContent).toContain(M.reason[code])
  })

  it('chat rows in the same log use the chat phrases (refused or failed), not the mail ones', async () => {
    h.deliveries = [
      { id: 'c1', kind: 'chat_test', to: ['json://••••'], subject: '[Amastan] Test message', status: 'refused', reason: 'plain_http', created_at: '2026-12-24T10:00:00Z' },
      { id: 'c2', kind: 'chat', to: ['jsons://alerts.example.net/••••'], subject: 'Alert', status: 'failed', reason: 'address_refused', created_at: '2026-12-24T10:01:00Z' },
    ]
    const { host } = await open()
    expect(host.textContent).toContain(M.chatReason.plain_http)
    expect(host.textContent).toContain(M.chatReason.address_refused)
    expect(host.textContent).not.toContain(M.reason.address_refused)
  })

  it('an unknown chat code uses the chatReasonOther phrase with the code, like the channel rows', async () => {
    h.deliveries = [
      { id: 'c3', kind: 'chat', to: ['jsons://alerts.example.net/••••'], subject: 'Alert', status: 'failed', reason: 'brand_new_code', created_at: '2026-12-24T10:02:00Z' },
    ]
    const { host } = await open()
    const cell = [...host.querySelectorAll('td .text-destructive')].map((e) => e.textContent).join('\n')
    expect(cell).toContain(M.chatReasonOther.replace('{{code}}', 'brand_new_code'))
    expect(cell.trim()).not.toBe('brand_new_code')
  })
})
