// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import fr from '@/i18n/locales/fr-FR/system.json'
import ar from '@/i18n/locales/ar-SA/system.json'
import { buttonsNamed, click, mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-5 phase 2, design §6.3: PagerDuty is sent by the alert service (Alertmanager), not as a chat
 * channel. The card reads GET /admin/mail/pagerduty (admin) and shows its state; a super admin saves
 * the routing key (write-only: never shown back, never kept in the field) with a region (us / eu)
 * through PUT /admin/mail/pagerduty, or removes it (DELETE). The two waiting states say the change
 * applies when the alert service restarts and how; "active" only when the server says so.
 */

const h = vi.hoisted(() => ({ roles: ['superadmin'], status: null, fail: {}, calls: [] }))

function httpError(status, detail) {
  return Object.assign(new Error(`HTTP ${status}`), { response: { status, data: { detail } } })
}

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: h.roles, ...flags(h.roles) }) }
})

vi.mock('@/shared/lib/api.js', () => {
  const route = async (method, url, body) => {
    h.calls.push({ method, url, body })
    const key = `${method} ${url}`
    if (h.fail[key]) throw h.fail[key]
    if (url !== '/admin/mail/pagerduty') throw new Error(`unexpected ${key}`)
    if (method === 'GET') return { data: h.status }
    if (method === 'PUT') return { data: STATUS.saved_waiting_for_alert_service }
    if (method === 'DELETE') return { data: STATUS.removed_waiting_for_alert_service }
    throw new Error(`unexpected ${key}`)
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

const APPLY = {
  how: 'restart the Alertmanager container with the support action: restart <container>',
  support_action: 'restart',
  container: "the alertmanager service container (support action 'containers' lists it)",
  not: 'restart-stack: compose up -d leaves an unchanged Alertmanager running',
  doc: 'docs/ops/breakglass.md',
}
const NOTE = 'Alertmanager keeps counts of PagerDuty sends since it started, not the result of the last one'
const base = (state, over = {}) => ({
  state,
  message: 'server text',
  active: state === 'active',
  apply: state.endsWith('waiting_for_alert_service') ? APPLY : null,
  last_result: null,
  last_result_note: NOTE,
  key_saved: false,
  region: null,
  region_loaded: null,
  alert_service: 'reachable',
  receiver_loaded: false,
  notifications: null,
  ...over,
})
const STATUS = {
  not_available: base('not_available', { alert_service: null, receiver_loaded: null }),
  not_configured: base('not_configured'),
  saved_waiting_for_alert_service: base('saved_waiting_for_alert_service', { key_saved: true, region: 'eu', region_loaded: 'us', receiver_loaded: true }),
  active: base('active', { key_saved: true, region: 'eu', region_loaded: 'eu', receiver_loaded: true, notifications: { attempted: 7, failed: 2 } }),
  removed_waiting_for_alert_service: base('removed_waiting_for_alert_service', { receiver_loaded: true, region_loaded: 'us' }),
  alert_service_unreachable: base('alert_service_unreachable', { active: null, key_saved: true, region: 'us', alert_service: 'unreachable', receiver_loaded: null, error: 'ConnectError' }),
}

const { default: PagerDutyCard } = await import('./PagerDutyCard.jsx')

const P = en.mailSettings.pd ?? {}
const esc = (v) => String(v ?? '\u0000missing').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const re = (v) => new RegExp(esc(v))
const KEY = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'

beforeEach(() => {
  h.roles = ['superadmin']
  h.status = STATUS.not_configured
  h.fail = {}
  h.calls = []
})

afterEach(async () => {
  document.body.innerHTML = ''
  await i18n.changeLanguage('en-US')
})

async function open(status, roles = ['superadmin']) {
  h.status = status
  h.roles = roles
  const m = await mountForTest(<PagerDutyCard />)
  await settle(4)
  return m
}
const card = (host) => host.querySelector('[data-pd-card]')
const stateOf = (host) => host.querySelector('[data-pd-state]')?.getAttribute('data-pd-state')
const calls = (method) => h.calls.filter((c) => c.method === method)

describe('W9-5 PagerDuty card: states read from the alert service', () => {
  it.each(Object.keys(STATUS))('%s has a label, a meaning and what to do in en, fr and ar', (state) => {
    for (const [lang, file] of [['en', en], ['fr', fr], ['ar', ar]]) {
      const pd = file.mailSettings?.pd ?? {}
      for (const part of ['state', 'meaning', 'todo']) {
        expect(typeof pd[part]?.[state], `${lang} pd.${part}.${state}`).toBe('string')
      }
    }
  })

  it.each(Object.keys(STATUS))('%s: the card shows that state, its meaning and what to do', async (state) => {
    const { host } = await open(STATUS[state])
    expect(stateOf(host)).toBe(state)
    const box = host.querySelector('[data-pd-state]')
    expect(box.textContent).toContain(P.state[state])
    expect(box.textContent).toContain(P.meaning[state])
    expect(box.textContent).toContain(P.todo[state])
  })

  it('the waiting states say "applies when the alert service restarts", name the restart path and check again', async () => {
    for (const state of ['saved_waiting_for_alert_service', 'removed_waiting_for_alert_service']) {
      const { host, unmount } = await open(STATUS[state])
      expect(host.textContent).toContain(P.applyHelp)
      expect(host.querySelector('a[href="/settings/remote-access"]')).toBeTruthy()
      const before = calls('GET').length
      await click(buttonsNamed(host, re(P.checkAgain))[0])
      await settle(3)
      expect(calls('GET').length).toBeGreaterThan(before)
      await unmount()
    }
  })

  it('waiting with the other region still loaded says which region the alert service uses', async () => {
    const { host } = await open(STATUS.saved_waiting_for_alert_service)
    expect(host.textContent).toContain(P.regionLoaded.replace('{{region}}', P.region.us))
  })

  it('active shows the counts since the alert service started and says there is no last result', async () => {
    const { host } = await open(STATUS.active)
    expect(host.textContent).toContain(P.counts.replace('{{attempted}}', '7').replace('{{failed}}', '2'))
    expect(host.textContent).toContain(P.noLastResult)
    expect(host.textContent).toContain(P.region.eu)
  })

  it('an unreachable alert service is said, never guessed, with a retry and the health page', async () => {
    const { host } = await open(STATUS.alert_service_unreachable)
    expect(stateOf(host)).toBe('alert_service_unreachable')
    expect(host.textContent).not.toContain(P.state.active)
    expect(host.querySelector('a[href="/health"]')).toBeTruthy()
    expect(buttonsNamed(host, re(P.checkAgain))).toHaveLength(1)
  })

  it('a read that fails says why and offers a retry', async () => {
    h.fail['GET /admin/mail/pagerduty'] = httpError(503, 'mail module unavailable')
    const { host } = await open(STATUS.not_configured)
    expect(host.textContent).toContain('mail module unavailable')
    expect(buttonsNamed(host, re(P.checkAgain))).toHaveLength(1)
  })

  it('not available: no form', async () => {
    const { host } = await open(STATUS.not_available)
    expect(host.querySelector('[data-pd-key]')).toBeNull()
    expect(host.querySelector('select')).toBeNull()
  })

  it('the card says PagerDuty itself has not been tested yet (en, fr, ar)', async () => {
    for (const file of [en, fr, ar]) expect(typeof file.mailSettings?.pd?.untested).toBe('string')
    const { host } = await open(STATUS.not_configured)
    expect(card(host).textContent).toContain(P.untested)
  })
})

describe('W9-5 PagerDuty card: the key is write-only', () => {
  it('not set up: key field (password type), region us or eu, save sends both and clears the field', async () => {
    const { host } = await open(STATUS.not_configured)
    const input = host.querySelector('[data-pd-key]')
    expect(input.getAttribute('type')).toBe('password')
    expect(input.getAttribute('autocomplete')).toBe('off')
    const select = host.querySelector('select[data-pd-region]')
    expect([...select.options].map((o) => o.value)).toEqual(['us', 'eu'])
    expect(select.value).toBe('us')
    await typeInto(input, KEY)
    select.value = 'eu'
    select.dispatchEvent(new Event('change', { bubbles: true }))
    await settle(1)
    await click(buttonsNamed(host, re(P.save))[0])
    await settle(4)
    expect(calls('PUT')).toEqual([{ method: 'PUT', url: '/admin/mail/pagerduty', body: { routing_key: KEY, region: 'eu' } }])
    expect(host.textContent).not.toContain(KEY)
    expect(host.querySelector('[data-pd-key]')?.value ?? '').toBe('')
  })

  it('a key that is not 20 to 64 letters and digits is refused before anything is sent', async () => {
    const { host } = await open(STATUS.not_configured)
    await typeInto(host.querySelector('[data-pd-key]'), 'short-key!')
    await click(buttonsNamed(host, re(P.save))[0])
    await settle(2)
    expect(calls('PUT')).toEqual([])
    expect(host.textContent).toContain(P.keyInvalid)
  })

  it('a saved key is shown as saved, never in a field, until Replace is chosen', async () => {
    const { host } = await open(STATUS.active)
    expect(host.querySelector('[data-pd-key-state]').textContent).toContain(P.keySaved)
    expect(host.querySelector('[data-pd-key]')).toBeNull()
    await click(buttonsNamed(host, re(P.replace))[0])
    await settle(1)
    expect(host.querySelector('[data-pd-key]').value).toBe('')
    expect(host.querySelector('select[data-pd-region]').value).toBe('eu')
  })

  it('remove asks first, then deletes the key', async () => {
    const { host } = await open(STATUS.active)
    await click(buttonsNamed(host, re(P.remove))[0])
    await settle(1)
    expect(calls('DELETE')).toEqual([])
    await click(buttonsNamed(host, re(P.removeConfirm))[0])
    await settle(3)
    expect(calls('DELETE')).toHaveLength(1)
  })

  it('a server refusal of the key shows the plain phrase', async () => {
    h.fail['PUT /admin/mail/pagerduty'] = httpError(422, 'refused (not_valid): this is not a PagerDuty integration key (Events API v2, letters and digits)')
    const { host } = await open(STATUS.not_configured)
    await typeInto(host.querySelector('[data-pd-key]'), KEY)
    await click(buttonsNamed(host, re(P.save))[0])
    await settle(4)
    expect(host.querySelector('[data-pd-error]').textContent).toContain(P.keyInvalid)
  })
})

describe('W9-5 PagerDuty card: roles, and it is not a chat channel', () => {
  it('an admin reads the state with no key field and no save or remove', async () => {
    const { host } = await open(STATUS.active, ['admin'])
    expect(stateOf(host)).toBe('active')
    expect(host.querySelector('[data-pd-key]')).toBeNull()
    expect(buttonsNamed(host, new RegExp(`${esc(P.save)}|${esc(P.replace)}|${esc(P.remove)}`))).toHaveLength(0)
    expect(host.textContent).toContain(P.superOnly)
  })

  it('an auditor does not call the admin-only read and sees no button', async () => {
    const { host } = await open(STATUS.active, ['auditor'])
    expect(h.calls).toEqual([])
    expect(host.querySelectorAll('button')).toHaveLength(0)
    expect(host.textContent).toContain(P.adminOnly)
  })

  it('never calls the chat channel routes', async () => {
    const { host } = await open(STATUS.not_configured)
    await typeInto(host.querySelector('[data-pd-key]'), KEY)
    await click(buttonsNamed(host, re(P.save))[0])
    await settle(3)
    expect(h.calls.filter((c) => c.url.startsWith('/admin/mail/chat'))).toEqual([])
  })

  it('renders in Arabic', async () => {
    await i18n.changeLanguage('ar-SA')
    const { host } = await open(STATUS.saved_waiting_for_alert_service)
    expect(host.querySelector('[data-pd-state]').textContent).toMatch(/[؀-ۿ]/)
  })
})
