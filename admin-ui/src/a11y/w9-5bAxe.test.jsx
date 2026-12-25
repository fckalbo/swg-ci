// @vitest-environment happy-dom
import axe from 'axe-core'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-5b console (plan item 6): axe-core on what this item adds to the chat channel and PagerDuty
 * cards (names, Rename, Replace link with its preview, the list notice; the test page ask and answer,
 * the failed pages), in en-US (ltr) and ar-SA (rtl), light and dark. Same rules and the same two
 * "cannot evaluate here" exclusions as a11y/w8cAxe.test.jsx, nothing more.
 */
const WCAG = { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] } }
const CANNOT_EVALUATE_HERE = new Set(['color-contrast', 'label-content-name-mismatch'])

function labelInNameMisses(root) {
  const out = []
  for (const el of root.querySelectorAll('button[aria-label], a[aria-label], [role="radio"][aria-label]')) {
    const visible = el.textContent.replace(/\s+/g, ' ').trim()
    const name = el.getAttribute('aria-label')
    if (visible && !name.toLowerCase().includes(visible.toLowerCase())) out.push(`${visible} / ${name}`)
  }
  return out
}

async function audit(context) {
  const r = await axe.run(context, WCAG)
  const violations = r.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.html.slice(0, 120)) }))
  const unknown = r.incomplete.filter((v) => !CANNOT_EVALUATE_HERE.has(v.id)).map((v) => v.id)
  return { violations, unknown, passes: r.passes.length, labelInName: labelInNameMisses(context) }
}

const h = vi.hoisted(() => ({ failPut: null }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: ['superadmin'], ...flags(['superadmin']) }) }
})

const CHANNELS = [
  { index: 0, id: 'a1', type: 'webhook', label: 'jsons://chat.example.com/••••', name: 'Security team', status: 'ok', include_names: false, last_result: 'sent', last_sent_at: '2026-12-24T10:00:00Z', last_attempt_at: '2026-12-24T10:00:00Z' },
  { index: 1, id: 'legacy-1', type: null, label: 'json://••••', name: null, status: 'refused', refused_reason: 'plain_http', include_names: false },
]
const PD = {
  state: 'active', active: true, key_saved: true, region: 'eu', region_loaded: 'eu', alert_service: 'reachable', receiver_loaded: true,
  notifications: { attempted: 9, failed: 3 }, failed_pages: 3, failed_pages_by_reason: { clientError: 2, serverError: 1 }, failed_pages_note: 'x',
}
const TEST = {
  result: 'not_accepted', reason: 'tls_failed', http_status: null, region: 'eu', dedup_key: 'amastan-test-0',
  resolve: { result: 'not_sent', reason: null, http_status: null }, alert_service: PD, note: 'x',
}

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/admin/mail/chat') return { data: { channels: CHANNELS } }
      if (url === '/admin/mail/pagerduty') return { data: PD }
      throw new Error(`unexpected GET ${url}`)
    }),
    post: vi.fn(async (url, body) => {
      if (url === '/admin/mail/chat/preview') {
        return { data: { type: body.type, samples: [{ title: '[Amastan · System] Database not answering', body: 'Down.', notify_type: 'failure' }] } }
      }
      if (url === '/admin/mail/pagerduty/test') return { data: TEST }
      throw new Error(`unexpected POST ${url}`)
    }),
    put: vi.fn(async () => {
      if (h.failPut) throw h.failPut
      return { data: { channels: CHANNELS } }
    }),
    delete: vi.fn(async () => ({ data: {} })),
  },
}))

const { default: ChatChannels } = await import('@/features/system/settings/ChatChannels.jsx')
const { default: PagerDutyCard } = await import('@/features/system/settings/PagerDutyCard.jsx')

const exact = (s) => new RegExp(`^${String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`)

afterEach(() => {
  document.body.innerHTML = ''
  h.failPut = null
})

describe.each([
  ['en-US', 'ltr', 'light'],
  ['en-US', 'ltr', 'dark'],
  ['ar-SA', 'rtl', 'light'],
  ['ar-SA', 'rtl', 'dark'],
])('axe WCAG 2.2 A/AA, W9-5b cards (%s, %s, %s)', (lang, dir, theme) => {
  beforeAll(async () => {
    await i18n.changeLanguage(lang)
    document.documentElement.lang = lang
    document.documentElement.dir = dir
    document.documentElement.classList.toggle('dark', theme === 'dark')
  })
  afterAll(async () => {
    await i18n.changeLanguage('en-US')
    document.documentElement.lang = 'en-US'
    document.documentElement.dir = 'ltr'
    document.documentElement.classList.remove('dark')
  })

  it('chat channels: names, the Rename form, then the Replace link form with its preview', async () => {
    const m = await mountForTest(<ChatChannels />)
    await settle(4)
    const row = m.host.querySelector('[data-chat-channel="0"]')
    await click(buttonsNamed(row, exact(i18n.t('mailSettings.chatChange.rename')))[0])
    await settle(2)
    expect(row.querySelector('[data-chat-rename]')).toBeTruthy()
    let res = await audit(m.host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    expect(res.passes).toBeGreaterThan(5)
    await click(buttonsNamed(row.querySelector('[data-chat-rename]'), exact(i18n.t('mailSettings.chatCancel')))[0])
    await settle(1)
    await click(buttonsNamed(row, exact(i18n.t('mailSettings.chatChange.replace')))[0])
    await settle(2)
    await typeInto(row.querySelector('[data-chat-replace-url]'), 'jsons://hooks.example.net/x/y')
    await click(buttonsNamed(row, new RegExp(i18n.t('mailSettings.chatNext').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))[0])
    await settle(4)
    expect(row.querySelector('[data-leaves-network]')).toBeTruthy()
    res = await audit(m.host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await m.unmount()
  })

  it('chat channels: the "list changed" notice after a 409', async () => {
    h.failPut = Object.assign(new Error('HTTP 409'), { response: { status: 409, data: { detail: 'channel_moved: x' } } })
    const m = await mountForTest(<ChatChannels />)
    await settle(4)
    const row = m.host.querySelector('[data-chat-channel="0"]')
    await click(buttonsNamed(row, exact(i18n.t('mailSettings.chatChange.rename')))[0])
    await settle(2)
    await typeInto(row.querySelector('[data-chat-rename-name]'), 'SOC')
    await click(buttonsNamed(row, exact(i18n.t('mailSettings.chatChange.renameSave')))[0])
    await settle(6)
    expect(m.host.querySelector('[data-chat-list-notice]')).toBeTruthy()
    const res = await audit(m.host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    await m.unmount()
  })

  it('PagerDuty: failed pages, the test page ask, then a not-accepted answer', async () => {
    const m = await mountForTest(<PagerDutyCard />)
    await settle(4)
    expect(m.host.querySelector('[data-pd-failed-pages]')).toBeTruthy()
    await click(buttonsNamed(m.host, exact(i18n.t('mailSettings.pdTest.send')))[0])
    await settle(1)
    let res = await audit(m.host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await click(buttonsNamed(m.host, exact(i18n.t('mailSettings.pdTest.confirm')))[0])
    await settle(5)
    expect(m.host.querySelector('[data-pd-test-result]')).toBeTruthy()
    res = await audit(m.host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    expect(res.labelInName).toEqual([])
    await m.unmount()
  })
})
