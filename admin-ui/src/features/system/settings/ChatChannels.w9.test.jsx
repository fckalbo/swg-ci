// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { buttonsNamed, click, mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-5 phase 2 (design docs/design/w9-5-chat-channels.md §1-§4, §7): the "Chat channels (webhook)"
 * card is a list of channels wired to the merged /admin/mail/chat routes.
 *
 * - each channel shows its label (never the link), its status and, when refused, the fixed reason
 *   phrase (plain_http at save or read; address_refused / own_addresses_unknown / cannot_resolve from
 *   the connect-time pin, kept as the channel's last error);
 * - Test posts to that channel only (POST /admin/mail/chat/{index}/test), never the old "every
 *   channel" route;
 * - add: before anything is saved the card says the message leaves the network (to the host typed)
 *   and shows the exact posts from POST /admin/mail/chat/preview, names off; Save sends
 *   {type: "webhook", url} and never include_names (a new channel has names off, §3.3);
 * - edit: names are turned on explicitly, with the warning and the names-on preview, through
 *   PUT /admin/mail/chat/{index}/privacy;
 * - remove asks first, and a refused channel can always be removed;
 * - roles: superadmin changes, admin reads and tests, a role the GET refuses (auditor) does not call
 *   it and sees no button.
 */

const h = vi.hoisted(() => ({ roles: ['superadmin'], channels: [], fail: {}, calls: [] }))

function httpError(status, detail) {
  return Object.assign(new Error(`HTTP ${status}`), { response: { status, data: { detail } } })
}

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: h.roles, ...flags(h.roles) }) }
})

const SAMPLES = (names) => [
  {
    title: '[Amastan · Security] Files flagged as a possible data leak',
    body: names
      ? 'Nadia Example (nadia.example@company.example) sent budget-2027.xlsx to files.example.net from PC-0001.'
      : 'U-ABCDEFGHIJKLMNOP (U-QRSTUVWXYZ234567) sent budget-2027.xlsx to files.example.net from PC-0001.',
    notify_type: 'warning',
  },
  { title: '[Amastan · System] Database not answering', body: 'The policy database is down.', notify_type: 'failure' },
]

vi.mock('@/shared/lib/api.js', () => {
  const route = async (method, url, body) => {
    h.calls.push({ method, url, body })
    const key = `${method} ${url}`
    if (h.fail[key]) throw h.fail[key]
    if (method === 'GET' && url === '/admin/mail/chat') return { data: { channels: h.channels } }
    if (method === 'POST' && url === '/admin/mail/chat/preview') {
      return {
        data: { type: body.type, service: 'Webhook', leaves_network: true, include_names: body.include_names, samples: SAMPLES(body.include_names) },
      }
    }
    if (method === 'POST' && url === '/admin/mail/chat') return { data: { channels: h.channels } }
    let m = url.match(/^\/admin\/mail\/chat\/(\d+)\/test$/)
    if (method === 'POST' && m) return { data: { index: Number(m[1]), type: 'webhook', status: 'sent' } }
    m = url.match(/^\/admin\/mail\/chat\/(\d+)\/privacy$/)
    if (method === 'PUT' && m) return { data: { channels: h.channels } }
    m = url.match(/^\/admin\/mail\/chat\/(\d+)$/)
    if (method === 'DELETE' && m) return { data: { channels: h.channels } }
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
const row = (over) => ({
  index: 0,
  id: 'a1',
  type: 'webhook',
  service: 'Webhook',
  label: 'jsons://chat.example.com/••••',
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

const LIST = [
  row({ index: 0, id: 'a1', last_attempt_at: '2026-12-24T10:00:00Z', last_sent_at: '2026-12-24T10:00:00Z', last_result: 'sent' }),
  row({ index: 1, id: 'b2', label: 'jsons://alerts.example.net/••••', last_result: 'failed', last_error: 'address_refused', last_attempt_at: '2026-12-24T10:01:00Z' }),
  row({
    index: 2,
    id: 'legacy-2',
    type: null,
    service: null,
    label: 'json://••••',
    status: 'refused',
    refused_reason: 'plain_http',
    refused_message: 'refused (plain_http): json:// posts over plain http; use an https link (Other webhook)',
  }),
  row({ index: 3, id: 'c3', label: 'jsons://own.example.org/••••', last_result: 'refused', last_error: 'own_addresses_unknown' }),
  row({ index: 4, id: 'd4', label: 'jsons://slow.example.org/••••', last_result: 'failed', last_error: 'cannot_resolve' }),
]

beforeEach(() => {
  h.roles = ['superadmin']
  h.channels = LIST
  h.fail = {}
  h.calls = []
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
const calls = (method, re) => h.calls.filter((c) => c.method === method && re.test(c.url))

describe('W9-5 chat channels: the list', () => {
  it('the phrases exist for every pin refusal and the plain-HTTP refusal', () => {
    for (const code of ['plain_http', 'address_refused', 'own_addresses_unknown', 'cannot_resolve']) {
      expect(typeof M.chatReason?.[code], code).toBe('string')
    }
  })

  it('lists every channel by its label with a status, never the link', async () => {
    const { host } = await open()
    for (const r of LIST) expect(rowEl(host, r.index)?.textContent, `row ${r.index}`).toContain(r.label)
    expect(rowEl(host, 0).getAttribute('data-chat-status')).toBe('sent')
    expect(rowEl(host, 2).getAttribute('data-chat-status')).toBe('refused')
    // The rows carry labels only (the card hint keeps its documented example link, outside the list).
    expect(host.querySelector('ul').textContent).not.toMatch(/hooks\/alerts|https:\/\//)
    for (const input of host.querySelectorAll('input')) expect(input.value).toBe('')
  })

  it('a refused channel shows its fixed phrase (plain HTTP), not the engine text, and what to do', async () => {
    const { host } = await open()
    const r = rowEl(host, 2)
    expect(r.textContent).toContain(M.chatReason.plain_http)
    expect(r.textContent).toContain(M.chatRefusedDo)
    expect(r.textContent).not.toContain('posts over plain http; use an https link (Other webhook)')
  })

  it.each([
    [1, 'address_refused'],
    [3, 'own_addresses_unknown'],
    [4, 'cannot_resolve'],
  ])('row %i shows the fixed phrase for %s', async (i, code) => {
    const { host } = await open()
    expect(rowEl(host, i).getAttribute('data-chat-status')).toBe('not-sent')
    expect(rowEl(host, i).textContent).toContain(M.chatReason[code])
  })

  it('an untested channel says so and offers its test', async () => {
    h.channels = [row({ index: 0 })]
    const { host } = await open()
    expect(rowEl(host, 0).getAttribute('data-chat-status')).toBe('not-tested')
    expect(rowEl(host, 0).textContent).toContain(M.chatNotTested)
    expect(buttonsNamed(rowEl(host, 0), re(M.chatTest))).toHaveLength(1)
  })

  it('shows whether names of people are sent to each channel (off by default)', async () => {
    h.channels = [row({ index: 0 }), row({ index: 1, id: 'n1', include_names: true })]
    const { host } = await open()
    expect(rowEl(host, 0).textContent).toContain(M.chatNamesOff)
    expect(rowEl(host, 1).textContent).toContain(M.chatNamesOn)
  })

  it('an empty list says so and points the super admin to the form', async () => {
    h.channels = []
    const { host } = await open()
    expect(host.textContent).toContain(M.chatEmpty)
    expect(host.querySelector('[data-chat-add]')).toBeTruthy()
  })

  it('a list that cannot be read says why and offers a retry', async () => {
    h.fail['GET /admin/mail/chat'] = httpError(503, 'mail engine unreachable')
    const { host } = await open()
    expect(host.textContent).toContain('mail engine unreachable')
    const before = calls('GET', /^\/admin\/mail\/chat$/).length
    await click(buttonsNamed(host, re(M.chatRetry))[0])
    await settle(3)
    expect(calls('GET', /^\/admin\/mail\/chat$/).length).toBeGreaterThan(before)
  })

  it('a stored channel of another kind is listed by its label, without naming the provider', async () => {
    h.channels = [row({ index: 0, type: 'slack', service: 'Slack', label: 'slack://T0001…/••••' })]
    const { host } = await open()
    expect(rowEl(host, 0).textContent).toContain('slack://T0001…/••••')
    expect(host.textContent.replace(/[a-z]+:\/\/\S*/g, '')).not.toMatch(/Slack/)
  })
})

describe('W9-5 chat channels: per-channel test', () => {
  it('Test posts to that channel only and shows the result on its row', async () => {
    const { host } = await open()
    await click(buttonsNamed(rowEl(host, 1), re(M.chatTest))[0])
    await settle(3)
    expect(calls('POST', /test$/).map((c) => c.url)).toEqual(['/admin/mail/chat/1/test'])
    expect(rowEl(host, 1).textContent).toContain(M.chatSent)
    expect(rowEl(host, 0).textContent).not.toContain(M.chatSent)
  })

  it('a test refused by the pin shows the fixed phrase on that row', async () => {
    const { api } = await import('@/shared/lib/api.js')
    vi.mocked(api.post).mockImplementationOnce(async (url) => {
      h.calls.push({ method: 'POST', url })
      return { data: { index: 0, type: 'webhook', status: 'failed', reason: 'address_refused', detail: 'the destination resolves to an address this appliance does not send to' } }
    })
    h.channels = [row({ index: 0 })]
    const { host } = await open()
    await click(buttonsNamed(rowEl(host, 0), re(M.chatTest))[0])
    await settle(3)
    expect(rowEl(host, 0).querySelector('[data-chat-test-result]').textContent).toContain(M.chatReason.address_refused)
  })

  it('a refused channel offers no test (it is never sent to) and the old every-channel test is gone', async () => {
    const { host } = await open()
    expect(buttonsNamed(rowEl(host, 2), re(M.chatTest))).toHaveLength(0)
    for (const b of buttonsNamed(host, re(M.chatTest))) await click(b)
    await settle(3)
    expect(calls('POST', /^\/admin\/mail\/chat\/test$/)).toEqual([])
  })
})

describe('W9-5 chat channels: add, with the outside-network warning and the preview', () => {
  async function typeLink(host, link) {
    await typeInto(host.querySelector('[data-chat-add] input'), link)
    await click(buttonsNamed(host.querySelector('[data-chat-add]'), re(M.chatNext))[0])
    await settle(4)
  }

  it('before saving: names the destination, shows the preview with names off, saves nothing', async () => {
    const { host } = await open()
    await typeLink(host, 'https://chat.example.com/hooks/alerts')
    const warn = host.querySelector('[data-leaves-network]')
    expect(warn.textContent).toContain(M.chatLeavesNetwork.replace('{{service}}', 'chat.example.com'))
    expect(host.textContent).toContain(M.chatNamesDefault)
    const preview = calls('POST', /preview$/)
    expect(preview).toHaveLength(1)
    expect(preview[0].body).toEqual({ type: 'webhook', include_names: false })
    const samples = host.querySelectorAll('[data-chat-sample]')
    expect(samples).toHaveLength(2)
    expect(samples[0].textContent).toContain('U-ABCDEFGHIJKLMNOP')
    expect(samples[0].textContent).not.toContain('Nadia Example')
    expect(samples[1].textContent).toContain(M.chatSeverity.failure)
    expect(calls('POST', /^\/admin\/mail\/chat$/)).toEqual([])
  })

  it('Save sends the webhook form only (no include_names) and clears the field', async () => {
    const { host } = await open()
    await typeLink(host, 'https://chat.example.com/hooks/alerts')
    await click(buttonsNamed(host, re(M.chatSave))[0])
    await settle(4)
    const posts = calls('POST', /^\/admin\/mail\/chat$/)
    expect(posts).toHaveLength(1)
    expect(posts[0].body).toEqual({ type: 'webhook', url: 'https://chat.example.com/hooks/alerts' })
    expect(host.querySelector('[data-chat-add] input').value).toBe('')
    expect(host.querySelector('[data-leaves-network]')).toBeNull()
  })

  it('the jsons:// form is accepted and its host is named', async () => {
    const { host } = await open()
    await typeLink(host, 'jsons://chat.example.com/hooks/alerts')
    expect(host.querySelector('[data-leaves-network]').textContent).toContain('chat.example.com')
  })

  it.each(['http://chat.example.com/hooks', 'json://chat.example.com/hooks', 'xml://chat.example.com/x', 'form://chat.example.com/x'])(
    'a plain-HTTP link (%s) is refused with the phrase, no preview, nothing saved',
    async (link) => {
      const { host } = await open()
      await typeLink(host, link)
      expect(host.querySelector('[data-chat-add]').textContent).toContain(M.chatReason.plain_http)
      expect(host.querySelector('[data-leaves-network]')).toBeNull()
      expect(calls('POST', /preview$|^\/admin\/mail\/chat$/)).toEqual([])
    },
  )

  it('Back returns to the link without saving', async () => {
    const { host } = await open()
    await typeLink(host, 'https://chat.example.com/hooks/alerts')
    await click(buttonsNamed(host, exact(M.chatBack))[0])
    await settle(2)
    expect(host.querySelector('[data-leaves-network]')).toBeNull()
    expect(host.querySelector('[data-chat-add] input').value).toBe('https://chat.example.com/hooks/alerts')
    expect(calls('POST', /^\/admin\/mail\/chat$/)).toEqual([])
  })

  it('a save refused by the server shows the fixed phrase, never the host or address it names', async () => {
    h.fail['POST /admin/mail/chat'] = httpError(422, 'refused (address_refused): chat.example.com resolves to loopback address')
    const { host } = await open()
    await typeLink(host, 'https://chat.example.com/hooks/alerts')
    await click(buttonsNamed(host, re(M.chatSave))[0])
    await settle(4)
    const err = host.querySelector('[data-chat-add-error]')
    expect(err.textContent).toContain(M.chatReason.address_refused)
    expect(err.textContent).not.toContain('loopback')
  })

  it('a preview that cannot be built blocks the save (the admin must see what is sent)', async () => {
    h.fail['POST /admin/mail/chat/preview'] = httpError(503, 'mail engine unreachable')
    const { host } = await open()
    await typeLink(host, 'https://chat.example.com/hooks/alerts')
    expect(host.textContent).toContain('mail engine unreachable')
    const save = buttonsNamed(host, re(M.chatSave))[0]
    expect(save.disabled).toBe(true)
  })

  it('offers no PagerDuty channel and no provider choice (only the HTTPS webhook form)', async () => {
    const { host } = await open()
    const add = host.querySelector('[data-chat-add]')
    expect(add.querySelectorAll('select, [role="radio"]')).toHaveLength(0)
    expect(add.textContent).not.toMatch(/PagerDuty/)
    expect(add.querySelector('input').getAttribute('placeholder')).toBe('jsons://chat.example.com/hooks/alerts')
  })
})

describe('W9-5 chat channels: edit (names) and remove', () => {
  it('names stay off until turned on explicitly, with the warning and the names-on preview', async () => {
    h.channels = [row({ index: 0 })]
    const { host } = await open()
    await click(buttonsNamed(rowEl(host, 0), exact(M.chatEdit))[0])
    await settle(2)
    const box = rowEl(host, 0).querySelector('input[type="checkbox"]')
    expect(box.checked).toBe(false)
    expect(calls('PUT', /privacy$/)).toEqual([])
    await click(box)
    await settle(4)
    const warn = rowEl(host, 0).querySelector('[data-leaves-network]')
    expect(warn.textContent).toContain(M.chatNamesWarning.replace('{{service}}', 'chat.example.com'))
    expect(calls('POST', /preview$/).at(-1).body).toEqual({ type: 'webhook', include_names: true })
    expect(rowEl(host, 0).querySelector('[data-chat-sample]').textContent).toContain('Nadia Example')
    expect(calls('PUT', /privacy$/)).toEqual([])
    await click(buttonsNamed(rowEl(host, 0), re(M.chatSave))[0])
    await settle(4)
    expect(calls('PUT', /privacy$/)).toEqual([{ method: 'PUT', url: '/admin/mail/chat/0/privacy', body: { include_names: true } }])
  })

  it('turning names off again saves without the names warning', async () => {
    h.channels = [row({ index: 0, include_names: true })]
    const { host } = await open()
    await click(buttonsNamed(rowEl(host, 0), exact(M.chatEdit))[0])
    await settle(2)
    await click(rowEl(host, 0).querySelector('input[type="checkbox"]'))
    await settle(3)
    expect(rowEl(host, 0).querySelector('[data-leaves-network]')).toBeNull()
    await click(buttonsNamed(rowEl(host, 0), re(M.chatSave))[0])
    await settle(4)
    expect(calls('PUT', /privacy$/)[0].body).toEqual({ include_names: false })
  })

  it('remove asks first, then deletes that channel; a refused channel can be removed', async () => {
    const { host } = await open()
    const removeBtn = buttonsNamed(rowEl(host, 2), exact(M.chatRemove))[0]
    await click(removeBtn)
    await settle(2)
    expect(calls('DELETE', /./)).toEqual([])
    await click(buttonsNamed(rowEl(host, 2), re(M.chatRemoveConfirm))[0])
    await settle(4)
    expect(calls('DELETE', /./).map((c) => c.url)).toEqual(['/admin/mail/chat/2'])
  })

  it('a refused channel cannot be edited (it is entered again instead)', async () => {
    const { host } = await open()
    expect(buttonsNamed(rowEl(host, 2), exact(M.chatEdit))).toHaveLength(0)
  })
})

describe('W9-5 chat channels: roles', () => {
  it('an admin reads and tests, with no add, edit or remove', async () => {
    const { host } = await open(['admin'])
    expect(host.querySelector('[data-chat-add]')).toBeNull()
    expect(buttonsNamed(host, new RegExp(`^(${esc(M.chatEdit)}|${esc(M.chatRemove)})$`))).toHaveLength(0)
    expect(buttonsNamed(rowEl(host, 0), re(M.chatTest))).toHaveLength(1)
    expect(host.textContent).toContain(M.chatSuperOnly)
  })

  it('an auditor does not call the admin-only read and sees no button', async () => {
    const { host } = await open(['auditor'])
    expect(h.calls).toEqual([])
    expect(host.querySelectorAll('button')).toHaveLength(0)
    expect(host.textContent).toContain(M.chatAdminOnly)
  })
})

describe('W9-5 chat channels: Arabic', () => {
  it('the refusal phrases and the warning render in Arabic', async () => {
    await i18n.changeLanguage('ar-SA')
    const { host } = await open()
    const text = rowEl(host, 2).textContent
    expect(text).toMatch(/[؀-ۿ]/)
    expect(text).not.toContain(M.chatReason.plain_http)
  })
})
