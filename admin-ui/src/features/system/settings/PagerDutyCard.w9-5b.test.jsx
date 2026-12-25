// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { buttonsNamed, click, mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-5b console (plan item 6; design docs/design/w9-5b-chat-backend.md §3, §3.2), on the existing
 * PagerDuty card:
 *
 * - Test page: POST /admin/mail/pagerduty/test, super admin only, asked first. "Accepted" only when
 *   the answer's result is "accepted"; every other reason in plain words (tls_failed: "The receiver's
 *   certificate could not be checked or was refused"); the alert service state that comes with the
 *   answer, and the sentence that this proves the key and the region, not that the alert service
 *   loaded it. 409 not_available / not_configured (and the engine's key_unreadable,
 *   region_not_valid): plain words, no button.
 * - Failed pages (CTO Q-COPY): from failed_pages, failed_pages_by_reason; never "Last page failed";
 *   "{{n}} pages could not be delivered since the alert service started" with plural forms; null is
 *   "not known" (never 0); 0 is "every page was delivered since the alert service started"; the
 *   reasons in plain words and the restart caveat.
 */

const h = vi.hoisted(() => ({ roles: ['superadmin'], status: null, test: null, fail: {}, calls: [] }))

function httpError(status, detail) {
  return Object.assign(new Error(`HTTP ${status}`), { response: { status, data: { detail } } })
}

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: h.roles, ...flags(h.roles) }) }
})

vi.mock('@/shared/lib/api.js', () => {
  const route = async (method, url, body, opts) => {
    h.calls.push({ method, url, body, opts })
    const key = `${method} ${url}`
    if (h.fail[key]) throw h.fail[key]
    if (method === 'GET' && url === '/admin/mail/pagerduty') return { data: h.status }
    if (method === 'POST' && url === '/admin/mail/pagerduty/test') return { data: h.test }
    throw new Error(`unexpected ${key}`)
  }
  return {
    api: {
      get: vi.fn((url) => route('GET', url)),
      post: vi.fn((url, body, opts) => route('POST', url, body, opts)),
      put: vi.fn((url, body) => route('PUT', url, body)),
      delete: vi.fn((url) => route('DELETE', url)),
    },
  }
})

const NOTE = 'PagerDuty pages Alertmanager could not deliver since it started (alertmanager_notifications_failed_total{integration="pagerduty"})'
const status = (state, over = {}) => ({
  state,
  message: 'server text',
  active: state === 'active',
  apply: null,
  last_result: null,
  last_result_note: 'server note',
  key_saved: true,
  region: 'eu',
  region_loaded: 'eu',
  alert_service: 'reachable',
  receiver_loaded: true,
  notifications: { attempted: 9, failed: 0 },
  failed_pages: 0,
  failed_pages_by_reason: {},
  failed_pages_note: NOTE,
  ...over,
})
const ACTIVE = status('active')
const SERVER_NOTE = 'This proves the key and the region; it does not prove that the alert service has loaded the key.'
const answer = (over = {}) => ({
  result: 'accepted',
  reason: null,
  http_status: 202,
  region: 'eu',
  dedup_key: 'amastan-test-0000',
  resolve: { result: 'accepted', reason: null, http_status: 202 },
  alert_service: status('saved_waiting_for_alert_service', { region_loaded: 'us' }),
  note: SERVER_NOTE,
  ...over,
})
const REASONS = [
  'invalid_key', 'rate_limited', 'address_refused', 'cannot_resolve', 'own_addresses_unknown', 'timeout',
  'tls_failed', 'unreachable', 'unexpected_answer',
]

const { default: PagerDutyCard } = await import('./PagerDutyCard.jsx')

const P = en.mailSettings.pd
const T = en.mailSettings.pdTest ?? {}
const F = en.mailSettings.pdPages ?? {}
const esc = (v) => String(v ?? '\u0000missing').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const re = (v) => new RegExp(esc(v))
const exact = (v) => new RegExp(`^${esc(v)}$`)

beforeEach(() => {
  h.roles = ['superadmin']
  h.status = ACTIVE
  h.test = answer()
  h.fail = {}
  h.calls = []
})

afterEach(async () => {
  document.body.innerHTML = ''
  await i18n.changeLanguage('en-US')
})

async function open(st = ACTIVE, roles = ['superadmin']) {
  h.status = st
  h.roles = roles
  const m = await mountForTest(<PagerDutyCard />)
  await settle(4)
  return m
}
const tests = () => h.calls.filter((c) => c.method === 'POST' && c.url === '/admin/mail/pagerduty/test')
const result = (host) => host.querySelector('[data-pd-test-result]')

async function sendTest(host) {
  const btn = buttonsNamed(host, exact(T.send))[0]
  expect(btn, 'Send a test page').toBeTruthy()
  await click(btn)
  await settle(1)
  await click(buttonsNamed(host, exact(T.confirm))[0])
  await settle(5)
}

describe('W9-5b PagerDuty test page', () => {
  it('asks first: nothing is sent until the super admin confirms, and Cancel sends nothing', async () => {
    const { host } = await open()
    await click(buttonsNamed(host, exact(T.send))[0])
    await settle(1)
    expect(host.querySelector('[data-pd-test-ask]')?.textContent).toContain(T.ask)
    expect(tests()).toEqual([])
    await click(buttonsNamed(host.querySelector('[data-pd-test-ask]'), exact(T.cancel))[0])
    await settle(1)
    expect(host.querySelector('[data-pd-test-ask]')).toBeNull()
    expect(tests()).toEqual([])
  })

  it('sends one POST with no body and a wait longer than the server one (60 s)', async () => {
    const { host } = await open()
    await sendTest(host)
    expect(tests()).toHaveLength(1)
    expect(tests()[0].body ?? {}).toEqual({})
    expect(tests()[0].opts?.timeout).toBeGreaterThan(60000)
  })

  it('accepted: says PagerDuty accepted it and the test incident was closed again', async () => {
    const { host } = await open()
    await sendTest(host)
    const r = result(host)
    expect(r.getAttribute('data-pd-test')).toBe('accepted')
    expect(r.textContent).toContain(T.accepted)
    expect(r.textContent).toContain(T.resolve.accepted)
    expect(r.textContent).not.toContain(T.notAccepted)
  })

  it('accepted but not closed: says to close the test incident in PagerDuty', async () => {
    h.test = answer({ resolve: { result: 'not_accepted', reason: 'timeout', http_status: null } })
    const { host } = await open()
    await sendTest(host)
    expect(result(host).textContent).toContain(T.resolve.not_accepted)
  })

  it('every answer says the alert service state and that this proves the key and region, not that the alert service loaded it', async () => {
    const { host } = await open()
    await sendTest(host)
    const r = result(host)
    expect(r.textContent).toContain(T.proves)
    expect(T.proves).toMatch(/key and the region/)
    expect(T.proves).toMatch(/not that the alert service/)
    expect(r.textContent).toContain(T.alertService.replace('{{state}}', P.state.saved_waiting_for_alert_service))
    expect(r.textContent).not.toContain(SERVER_NOTE)
  })

  it('the card status follows the alert service state that came with the answer', async () => {
    const { host } = await open()
    await sendTest(host)
    expect(host.querySelector('[data-pd-state]').getAttribute('data-pd-state')).toBe('saved_waiting_for_alert_service')
  })

  it.each(REASONS)('not accepted (%s): never "accepted", the plain phrase, the alert-service sentence', async (reason) => {
    h.test = answer({ result: 'not_accepted', reason, http_status: reason === 'invalid_key' ? 400 : null, resolve: { result: 'not_sent', reason: null, http_status: null } })
    const { host } = await open()
    await sendTest(host)
    const r = result(host)
    expect(r.getAttribute('data-pd-test')).toBe('not_accepted')
    expect(r.textContent).toContain(T.notAccepted)
    expect(r.textContent).not.toContain(T.accepted)
    expect(typeof T.reason?.[reason]).toBe('string')
    expect(r.textContent).toContain(T.reason[reason])
    expect(r.textContent).toContain(T.proves)
    expect(r.textContent).not.toContain(T.resolve?.accepted)
  })

  it('tls_failed says the receiver certificate could not be checked or was refused', async () => {
    h.test = answer({ result: 'not_accepted', reason: 'tls_failed', http_status: null, detail: "The receiver's certificate could not be checked or was refused" })
    const { host } = await open()
    await sendTest(host)
    expect(T.reason.tls_failed).toContain("The receiver's certificate could not be checked or was refused")
    expect(result(host).textContent).toContain(T.reason.tls_failed)
  })

  it('an unknown reason or a missing result is never shown as accepted', async () => {
    h.test = answer({ result: 'something_new', reason: 'brand_new_code' })
    const { host } = await open()
    await sendTest(host)
    const r = result(host)
    expect(r.getAttribute('data-pd-test')).toBe('not_accepted')
    expect(r.textContent).not.toContain(T.accepted)
    expect(r.textContent).toContain(T.reasonOther.replace('{{code}}', 'brand_new_code'))
  })

  it('the PagerDuty answer code is shown as a number when there is one', async () => {
    h.test = answer({ result: 'not_accepted', reason: 'unexpected_answer', http_status: 500 })
    const { host } = await open()
    await sendTest(host)
    expect(result(host).textContent).toContain(T.httpStatus.replace('{{status}}', '500'))
  })

  it.each(['not_available', 'not_configured', 'key_unreadable', 'region_not_valid'])(
    '409 %s: plain words, no button in the result, the card is read again',
    async (state) => {
      h.fail['POST /admin/mail/pagerduty/test'] = httpError(409, { state, message: 'server words' })
      const { host } = await open()
      const before = h.calls.filter((c) => c.method === 'GET').length
      await sendTest(host)
      const r = host.querySelector('[data-pd-test-refused]')
      expect(r?.textContent).toBe(T.refused[state])
      expect(r.querySelectorAll('button')).toHaveLength(0)
      expect(host.textContent).not.toContain('server words')
      expect(result(host)).toBeNull()
      expect(h.calls.filter((c) => c.method === 'GET').length).toBeGreaterThan(before)
    },
  )

  it('no key saved or not available: no test button', async () => {
    for (const st of [status('not_configured', { key_saved: false, receiver_loaded: false }), status('not_available', { key_saved: false })]) {
      const { host, unmount } = await open(st)
      expect(buttonsNamed(host, exact(T.send))).toHaveLength(0)
      await unmount()
    }
  })

  it('a key that waits for the alert service can be tested (the test reads the saved key)', async () => {
    const { host } = await open(status('saved_waiting_for_alert_service', { region_loaded: 'us' }))
    expect(buttonsNamed(host, exact(T.send))).toHaveLength(1)
  })

  it('an admin sees no test button and is told who can send one; an auditor gets no call and no button', async () => {
    let m = await open(ACTIVE, ['admin'])
    expect(buttonsNamed(m.host, exact(T.send))).toHaveLength(0)
    expect(m.host.textContent).toContain(T.superOnly)
    await m.unmount()
    h.calls = []
    m = await open(ACTIVE, ['auditor'])
    expect(h.calls).toEqual([])
    expect(m.host.querySelectorAll('button')).toHaveLength(0)
  })

  it('another error (503) shows the server message and no result', async () => {
    h.fail['POST /admin/mail/pagerduty/test'] = httpError(503, 'mail engine unavailable')
    const { host } = await open()
    await sendTest(host)
    expect(host.querySelector('[data-pd-test-error]')?.textContent).toContain('mail engine unavailable')
    expect(result(host)).toBeNull()
  })
})

describe('W9-5b PagerDuty failed pages (CTO Q-COPY)', () => {
  const pages = (host) => host.querySelector('[data-pd-failed-pages]')

  it('never writes "Last page failed" in any language file', async () => {
    const all = JSON.stringify(en.mailSettings.pdPages ?? null) + JSON.stringify(en.mailSettings.pdTest ?? null)
    expect(all).not.toMatch(/last page failed/i)
    const { host } = await open(status('active', { failed_pages: 3, failed_pages_by_reason: { serverError: 3 } }))
    expect(host.textContent).not.toMatch(/last page failed/i)
  })

  it('0: every page was delivered since the alert service started', async () => {
    const { host } = await open(status('active', { failed_pages: 0 }))
    const p = pages(host)
    expect(p?.getAttribute('data-pd-failed')).toBe('0')
    expect(p.textContent).toContain(F.none)
    expect(p.textContent).toContain(F.restart)
  })

  it.each([
    [1, 'en', '1 page could not be delivered since the alert service started'],
    [3, 'en', '3 pages could not be delivered since the alert service started'],
  ])('%i: the plural sentence (%s)', async (n, _lang, text) => {
    const { host } = await open(status('active', { failed_pages: n, failed_pages_by_reason: { clientError: n } }))
    expect(pages(host).textContent).toContain(text)
    expect(pages(host).getAttribute('data-pd-failed')).toBe(String(n))
  })

  it('null: "not known", never 0 or "every page was delivered"', async () => {
    const { host } = await open(status('alert_service_unreachable', { active: null, alert_service: 'unreachable', receiver_loaded: null, notifications: null, failed_pages: null, failed_pages_by_reason: null }))
    const p = pages(host)
    expect(p?.getAttribute('data-pd-failed')).toBe('unknown')
    expect(p.textContent).toContain(F.unknown)
    expect(p.textContent).not.toContain(F.none)
    expect(p.textContent).not.toMatch(/\b0\b/)
  })

  it('the reasons in plain words with their counts, never the metric or the server note', async () => {
    const { host } = await open(status('active', { failed_pages: 5, failed_pages_by_reason: { clientError: 2, serverError: 1, other: 1, unknown: 1 } }))
    const p = pages(host)
    for (const [code, n] of [['clientError', 2], ['serverError', 1], ['other', 1], ['unknown', 1]]) {
      expect(p.textContent).toContain(F.reasonCount.replace('{{reason}}', F.reason[code]).replace('{{count}}', String(n)))
    }
    expect(p.textContent).not.toContain('alertmanager_notifications_failed_total')
    expect(p.textContent).not.toContain('clientError')
    expect(p.textContent).toContain(F.restart)
    expect(p.textContent).toContain(F.todo)
  })

  it('an unknown reason label is named as another reason', async () => {
    const { host } = await open(status('active', { failed_pages: 2, failed_pages_by_reason: { brandNew: 2 } }))
    expect(pages(host).textContent).toContain(F.reasonCount.replace('{{reason}}', F.reasonOther.replace('{{code}}', 'brandNew')).replace('{{count}}', '2'))
  })

  it('replaces the older counts line: the tries are said once, the failures by the new sentence', async () => {
    const { host } = await open(status('active', { notifications: { attempted: 9, failed: 2 }, failed_pages: 2, failed_pages_by_reason: { serverError: 2 } }))
    expect(host.textContent).not.toContain(P.counts.replace('{{attempted}}', '9').replace('{{failed}}', '2'))
    expect(host.textContent).toContain(F.tried.replace('{{count}}', '9'))
  })

  it('no block when no key is saved and nothing is loaded, or when not available', async () => {
    for (const st of [status('not_configured', { key_saved: false, receiver_loaded: false, failed_pages: null }), status('not_available', { key_saved: false, failed_pages: null })]) {
      const { host, unmount } = await open(st)
      expect(pages(host)).toBeNull()
      await unmount()
    }
  })

  it('an admin sees the failed pages too (it is part of the read)', async () => {
    const { host } = await open(status('active', { failed_pages: 1, failed_pages_by_reason: { other: 1 } }), ['admin'])
    expect(pages(host)).toBeTruthy()
  })

  it.each([
    ['fr-FR', 1], ['fr-FR', 2], ['fr-FR', 1000000],
    ['ar-SA', 1], ['ar-SA', 2], ['ar-SA', 3], ['ar-SA', 11], ['ar-SA', 100],
  ])('%s with %i failed: a plural form of that language, not the base fallback or English', async (lang, n) => {
    await i18n.changeLanguage(lang)
    const { host } = await open(status('active', { failed_pages: n, failed_pages_by_reason: { other: n } }))
    const text = host.querySelector('[data-pd-failed-sentence]')?.textContent || ''
    const base = i18n.t('mailSettings.pdPages.failed', { count: n, lng: lang, defaultValue: '' })
    const file = (await import(`@/i18n/locales/${lang}/system.json`)).default.mailSettings.pdPages ?? {}
    expect(text).toBe(base)
    expect(text).not.toBe(String(file.failed ?? '').replace('{{count}}', String(n)))
    expect(text).not.toContain('could not be delivered')
  })
})
