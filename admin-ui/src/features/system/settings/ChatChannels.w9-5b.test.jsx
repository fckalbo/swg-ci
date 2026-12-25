// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { buttonsNamed, click, mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-5b console (plan item 6; design docs/design/w9-5b-chat-backend.md §1, §2): the chat channel
 * card extends its rows, it does not add a second list.
 *
 * - Replace link: PUT /admin/mail/chat/{index} with the row id, through the same checks as Add (the
 *   same local refusals, the same preview with names off, the same mailSettings.chatReason phrases).
 *   After a new link the row says its status was cleared and names of people are off again.
 * - 409 channel_moved and 404 no_such_channel: the list is read again and the card says so in plain
 *   words; nothing else is claimed.
 * - A clear name per channel: shown in the list, set on Add (optional), changed with Rename (id and
 *   name only, the link is not sent) or with a new link; the name refusals use their phrases.
 * - Roles: superadmin only for Rename and Replace link; admin and auditor see no such button.
 */

const h = vi.hoisted(() => ({ roles: ['superadmin'], channels: [], fail: {}, calls: [], after: null }))

function httpError(status, detail) {
  return Object.assign(new Error(`HTTP ${status}`), { response: { status, data: { detail } } })
}

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: h.roles, ...flags(h.roles) }) }
})

const SAMPLES = [
  { title: '[Amastan · System] Database not answering', body: 'The policy database is down.', notify_type: 'failure' },
]

vi.mock('@/shared/lib/api.js', () => {
  const route = async (method, url, body) => {
    h.calls.push({ method, url, body })
    const key = `${method} ${url}`
    if (h.fail[key]) {
      const err = h.fail[key]
      if (h.after) {
        h.channels = h.after
        h.after = null
      }
      throw err
    }
    if (method === 'GET' && url === '/admin/mail/chat') return { data: { channels: h.channels } }
    if (method === 'POST' && url === '/admin/mail/chat/preview') {
      return { data: { type: body.type, service: 'Webhook', leaves_network: true, include_names: body.include_names, samples: SAMPLES } }
    }
    if (method === 'POST' && url === '/admin/mail/chat') return { data: { channels: h.channels } }
    const m = url.match(/^\/admin\/mail\/chat\/(\d+)$/)
    if (method === 'PUT' && m) {
      if (h.after) {
        h.channels = h.after
        h.after = null
      }
      return { data: { channels: h.channels, changed: { index: Number(m[1]), id: body.id } } }
    }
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

const { default: ChatChannels } = await import('./ChatChannels.jsx')

const M = en.mailSettings
const C = M.chatChange ?? {}
const row = (over) => ({
  index: 0,
  id: 'a1',
  type: 'webhook',
  service: 'Webhook',
  label: 'jsons://chat.example.com/••••',
  name: null,
  status: 'ok',
  refused_reason: null,
  refused_message: null,
  include_names: false,
  last_attempt_at: null,
  last_sent_at: null,
  last_result: null,
  last_error: null,
  ...over,
})

const SENT = row({
  index: 0,
  id: 'a1',
  name: 'Security team',
  include_names: true,
  last_attempt_at: '2026-12-24T10:00:00Z',
  last_sent_at: '2026-12-24T10:00:00Z',
  last_result: 'sent',
})
const REFUSED = row({
  index: 1,
  id: 'legacy-1',
  type: null,
  service: null,
  label: 'json://••••',
  status: 'refused',
  refused_reason: 'plain_http',
  refused_message: 'refused (plain_http): json:// posts over plain http',
})
const NEW_LINK = 'jsons://hooks.example.net/services/T000/B000/XXXX'

beforeEach(() => {
  h.roles = ['superadmin']
  h.channels = [SENT, REFUSED]
  h.fail = {}
  h.calls = []
  h.after = null
})

afterEach(async () => {
  document.body.innerHTML = ''
  await i18n.changeLanguage('en-US')
})

async function open(roles = ['superadmin']) {
  h.roles = roles
  const m = await mountForTest(<ChatChannels />)
  await settle(4)
  return m
}

const esc = (v) => String(v ?? '\u0000missing').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const re = (v) => new RegExp(esc(v))
const exact = (v) => new RegExp(`^${esc(v)}$`)
const rowEl = (host, i) => host.querySelector(`[data-chat-channel="${i}"]`)
const calls = (method, rx) => h.calls.filter((c) => c.method === method && rx.test(c.url))
const puts = () => calls('PUT', /^\/admin\/mail\/chat\/\d+$/)
const gets = () => calls('GET', /^\/admin\/mail\/chat$/).length

async function openReplace(host, i) {
  const btn = buttonsNamed(rowEl(host, i), exact(C.replace))[0]
  expect(btn, 'Replace link button').toBeTruthy()
  await click(btn)
  await settle(2)
  return rowEl(host, i).querySelector('[data-chat-replace]')
}

async function replaceTo(host, i, link, name) {
  const box = await openReplace(host, i)
  await typeInto(box.querySelector('[data-chat-replace-url]'), link)
  if (name != null) await typeInto(box.querySelector('[data-chat-replace-name]'), name)
  await click(buttonsNamed(box, re(M.chatNext))[0])
  await settle(4)
  return box
}

async function openRename(host, i) {
  const btn = buttonsNamed(rowEl(host, i), exact(C.rename))[0]
  expect(btn, 'Rename button').toBeTruthy()
  await click(btn)
  await settle(2)
  return rowEl(host, i).querySelector('[data-chat-rename]')
}

describe('W9-5b chat channels: a clear name per channel', () => {
  it('the list shows the name of a named channel, and says when a channel has none', async () => {
    const { host } = await open()
    expect(rowEl(host, 0).querySelector('[data-chat-name]')?.textContent).toBe('Security team')
    expect(rowEl(host, 1).querySelector('[data-chat-name]')?.textContent).toBe(C.noName)
    expect(rowEl(host, 0).textContent).toContain(SENT.label)
  })

  it('Rename sends the row id and the name only (never a link field) and says it is saved', async () => {
    const { host } = await open()
    const box = await openRename(host, 0)
    const input = box.querySelector('[data-chat-rename-name]')
    expect(input.value).toBe('Security team')
    expect(box.querySelector('label[for]')?.textContent).toBe(C.nameField)
    await typeInto(input, '  SOC on call  ')
    await click(buttonsNamed(box, exact(C.renameSave))[0])
    await settle(4)
    expect(puts()).toEqual([{ method: 'PUT', url: '/admin/mail/chat/0', body: { id: 'a1', name: 'SOC on call' } }])
    expect(rowEl(host, 0).textContent).toContain(C.renamed)
  })

  it('Rename cannot save an empty name or the same name', async () => {
    const { host } = await open()
    const box = await openRename(host, 0)
    const save = buttonsNamed(box, exact(C.renameSave))[0]
    expect(save.disabled).toBe(true)
    await typeInto(box.querySelector('[data-chat-rename-name]'), '   ')
    expect(buttonsNamed(box, exact(C.renameSave))[0].disabled).toBe(true)
    expect(puts()).toEqual([])
  })

  it.each(['name_empty', 'name_too_long', 'name_not_printable', 'name_looks_like_link', 'name_not_text', 'nothing_to_change'])(
    'a %s refusal shows its phrase, never the server text or the value typed',
    async (code) => {
      h.fail['PUT /admin/mail/chat/0'] = httpError(422, `refused (${code}): the server words https://x.example/secret`)
      const { host } = await open()
      const box = await openRename(host, 0)
      await typeInto(box.querySelector('[data-chat-rename-name]'), 'https://pasted.example/abc')
      await click(buttonsNamed(box, exact(C.renameSave))[0])
      await settle(4)
      const err = rowEl(host, 0).querySelector('[data-chat-change-error]')
      expect(err?.textContent).toBe(M.chatReason[code])
      expect(rowEl(host, 0).textContent).not.toContain('the server words')
    },
  )

  it('a refused channel can be renamed too', async () => {
    const { host } = await open()
    const box = await openRename(host, 1)
    await typeInto(box.querySelector('[data-chat-rename-name]'), 'Old link')
    await click(buttonsNamed(box, exact(C.renameSave))[0])
    await settle(4)
    expect(puts()[0]).toEqual({ method: 'PUT', url: '/admin/mail/chat/1', body: { id: 'legacy-1', name: 'Old link' } })
  })

  it('Add takes an optional name: sent trimmed when typed, left out when empty', async () => {
    const { host } = await open()
    const add = host.querySelector('[data-chat-add]')
    expect(add.querySelector('input').getAttribute('placeholder')).toBe('jsons://chat.example.com/hooks/alerts')
    const name = add.querySelector('[data-chat-add-name]')
    expect(name, 'name field on Add').toBeTruthy()
    expect(add.querySelector(`label[for="${name.id}"]`)?.textContent).toBe(C.addNameField)
    await typeInto(add.querySelector('input'), NEW_LINK)
    await typeInto(name, ' Help desk ')
    await click(buttonsNamed(add, re(M.chatNext))[0])
    await settle(4)
    await click(buttonsNamed(add, exact(M.chatSave))[0])
    await settle(4)
    expect(calls('POST', /^\/admin\/mail\/chat$/).map((c) => c.body)).toEqual([{ type: 'webhook', url: NEW_LINK, name: 'Help desk' }])
  })
})

describe('W9-5b chat channels: replace a link', () => {
  it('before saving: the same checks as Add (plain HTTP and other kinds are refused locally, nothing sent)', async () => {
    const { host } = await open()
    let box = await openReplace(host, 0)
    await typeInto(box.querySelector('[data-chat-replace-url]'), 'json://hooks.example.net/x')
    await click(buttonsNamed(box, re(M.chatNext))[0])
    await settle(2)
    expect(rowEl(host, 0).querySelector('[data-chat-change-error]')?.textContent).toBe(M.chatReason.plain_http)
    box = rowEl(host, 0).querySelector('[data-chat-replace]')
    await typeInto(box.querySelector('[data-chat-replace-url]'), 'mailto://someone@example.com')
    await click(buttonsNamed(box, re(M.chatNext))[0])
    await settle(2)
    expect(rowEl(host, 0).querySelector('[data-chat-change-error]')?.textContent).toBe(M.chatReason.scheme_not_allowed)
    expect(puts()).toEqual([])
    expect(calls('POST', /preview$/)).toEqual([])
  })

  it('before saving: names the new destination, shows the posts with names off and says what a new link resets', async () => {
    const { host } = await open()
    const box = await replaceTo(host, 0, NEW_LINK)
    expect(box.querySelector('[data-leaves-network]').textContent).toContain(M.chatLeavesNetwork.replace('{{service}}', 'hooks.example.net'))
    expect(calls('POST', /preview$/).at(-1).body).toEqual({ type: 'webhook', include_names: false })
    expect(box.textContent).toContain(C.replaceResets)
    expect(puts()).toEqual([])
  })

  it('Save sends the row id and the webhook form, keeps the name when none is typed, then says the status and names were reset', async () => {
    h.after = [{ ...SENT, label: 'jsons://hooks.example.net/••••', include_names: false, last_sent_at: null, last_attempt_at: null, last_result: null }, REFUSED]
    const { host } = await open()
    const box = await replaceTo(host, 0, NEW_LINK)
    await click(buttonsNamed(box, exact(C.replaceSave))[0])
    await settle(5)
    expect(puts()).toEqual([{ method: 'PUT', url: '/admin/mail/chat/0', body: { id: 'a1', type: 'webhook', url: NEW_LINK } }])
    const r = rowEl(host, 0)
    expect(r.textContent).toContain(C.replaced)
    expect(r.getAttribute('data-chat-status')).toBe('not-tested')
    expect(r.textContent).toContain(M.chatNamesOff)
    expect(r.textContent).not.toContain(NEW_LINK)
    expect(r.querySelector('[data-chat-replace]')).toBeNull()
  })

  it('a new name typed with the new link is sent with it', async () => {
    const { host } = await open()
    const box = await replaceTo(host, 0, NEW_LINK, ' Night shift ')
    await click(buttonsNamed(box, exact(C.replaceSave))[0])
    await settle(4)
    expect(puts()[0].body).toEqual({ id: 'a1', type: 'webhook', url: NEW_LINK, name: 'Night shift' })
  })

  it('a refused channel can get a new link, and the row says so next to what to do', async () => {
    const { host } = await open()
    expect(rowEl(host, 1).textContent).toContain(C.refusedReplaceDo)
    const box = await replaceTo(host, 1, NEW_LINK)
    await click(buttonsNamed(box, exact(C.replaceSave))[0])
    await settle(4)
    expect(puts()[0]).toEqual({ method: 'PUT', url: '/admin/mail/chat/1', body: { id: 'legacy-1', type: 'webhook', url: NEW_LINK } })
  })

  it.each(['plain_http', 'address_refused', 'own_addresses_unknown', 'cannot_resolve', 'verify_param', 'scheme_not_allowed'])(
    'a %s refusal of the new link uses the same phrase as Add',
    async (code) => {
      h.fail['PUT /admin/mail/chat/0'] = httpError(422, `refused (${code}): hooks.example.net said no`)
      const { host } = await open()
      const box = await replaceTo(host, 0, NEW_LINK)
      await click(buttonsNamed(box, exact(C.replaceSave))[0])
      await settle(4)
      expect(rowEl(host, 0).querySelector('[data-chat-change-error]')?.textContent).toBe(M.chatReason[code])
      expect(rowEl(host, 0).textContent).not.toContain('said no')
      expect(rowEl(host, 0).textContent).not.toContain(C.replaced)
    },
  )

  it('409 channel_moved: the list is read again and the card says so in plain words', async () => {
    h.fail['PUT /admin/mail/chat/0'] = httpError(409, 'channel_moved: the channel at this index is another one; read the list again')
    h.after = [row({ index: 0, id: 'z9', label: 'jsons://other.example.org/••••' }), REFUSED]
    const { host } = await open()
    const before = gets()
    const box = await replaceTo(host, 0, NEW_LINK)
    await click(buttonsNamed(box, exact(C.replaceSave))[0])
    await settle(6)
    expect(gets()).toBeGreaterThan(before)
    const notice = host.querySelector('[data-chat-list-notice]')
    expect(notice?.getAttribute('role')).toBe('status')
    expect(notice?.textContent).toBe(C.moved)
    expect(host.textContent).not.toContain('read the list again')
    expect(rowEl(host, 0).textContent).toContain('jsons://other.example.org/••••')
    expect(host.textContent).not.toContain(C.replaced)
  })

  it('404 no_such_channel: the list is read again and the card says the channel is gone', async () => {
    h.fail['PUT /admin/mail/chat/0'] = httpError(404, 'no_such_channel: there is no channel at this index')
    h.after = [{ ...REFUSED, index: 0 }]
    const { host } = await open()
    const before = gets()
    const box = await replaceTo(host, 0, NEW_LINK)
    await click(buttonsNamed(box, exact(C.replaceSave))[0])
    await settle(6)
    expect(gets()).toBeGreaterThan(before)
    expect(host.querySelector('[data-chat-list-notice]')?.textContent).toBe(C.gone)
    expect(host.textContent).not.toContain('there is no channel at this index')
  })

  it('a rename answered 409 is handled the same way', async () => {
    h.fail['PUT /admin/mail/chat/0'] = httpError(409, 'channel_moved: the channel at this index is another one; read the list again')
    const { host } = await open()
    const box = await openRename(host, 0)
    await typeInto(box.querySelector('[data-chat-rename-name]'), 'SOC')
    await click(buttonsNamed(box, exact(C.renameSave))[0])
    await settle(6)
    expect(host.querySelector('[data-chat-list-notice]')?.textContent).toBe(C.moved)
  })

  it('Cancel closes the form and sends nothing', async () => {
    const { host } = await open()
    const box = await openReplace(host, 0)
    await typeInto(box.querySelector('[data-chat-replace-url]'), NEW_LINK)
    await click(buttonsNamed(box, exact(M.chatCancel))[0])
    await settle(2)
    expect(rowEl(host, 0).querySelector('[data-chat-replace]')).toBeNull()
    expect(puts()).toEqual([])
  })
})

describe('W9-5b chat channels: roles', () => {
  it('an admin sees the names but no Rename or Replace link', async () => {
    const { host } = await open(['admin'])
    expect(rowEl(host, 0).querySelector('[data-chat-name]')?.textContent).toBe('Security team')
    expect(buttonsNamed(host, new RegExp(`^(${esc(C.rename)}|${esc(C.replace)})$`))).toHaveLength(0)
  })

  it('an auditor gets no call and no button', async () => {
    const { host } = await open(['auditor'])
    expect(h.calls).toEqual([])
    expect(host.querySelectorAll('button')).toHaveLength(0)
  })
})

describe('W9-5b chat channels: Arabic', () => {
  it('the replace form and the moved notice render in Arabic', async () => {
    await i18n.changeLanguage('ar-SA')
    h.fail['PUT /admin/mail/chat/0'] = httpError(409, 'channel_moved: the channel at this index is another one; read the list again')
    const { host } = await open()
    const btn = buttonsNamed(rowEl(host, 0), /[؀-ۿ]/).find((b) => b.textContent === i18n.t('mailSettings.chatChange.replace'))
    expect(btn, 'Arabic Replace link').toBeTruthy()
    expect(btn.textContent).not.toBe(C.replace)
    await click(btn)
    await settle(2)
    const box = rowEl(host, 0).querySelector('[data-chat-replace]')
    await typeInto(box.querySelector('[data-chat-replace-url]'), NEW_LINK)
    await click(buttonsNamed(box, new RegExp(esc(i18n.t('mailSettings.chatNext'))))[0])
    await settle(4)
    await click(buttonsNamed(box, exact(i18n.t('mailSettings.chatChange.replaceSave')))[0])
    await settle(6)
    const notice = host.querySelector('[data-chat-list-notice]')?.textContent || ''
    expect(notice).toMatch(/[؀-ۿ]/)
    expect(notice).not.toBe(C.moved)
  })
})
