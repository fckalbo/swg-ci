// @vitest-environment happy-dom
import axe from 'axe-core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'
import { api } from '@/shared/lib/api.js'

/**
 * W9 item 9 (finding W10 F1 HEALTH-SELFTEST-ALWAYS-PASSED). GET /admin/selftest/last answers
 * {available: false, report: null, reason} or {available: true, report: {started_at, checks: [{id,
 * title, status, detail, fix}], ...}} (sidecar/app/selftest/routes.py:22, the gate of the /last handler; the report is
 * appliance-cli/internal/selftest/selftest.go Report). Status is pass | warn | fail | skip
 * (sidecar/app/selftest/probe.py:27). "All checks passed" is said only when a result exists, it has at
 * least one check and every check is "pass". Anything that cannot be read never says "passed".
 */

const authState = {
  hydrated: true,
  user: { username: 'audit' },
  roles: ['auditor'],
  isAdmin: false,
  isSuperadmin: false,
  isAuditReader: true,
  canAuditRead: true,
  canPolicyEdit: false,
}
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => authState }))

const w8 = { on: false }
vi.mock('@/app/consoleW8.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useConsoleW8: () => ({ ready: true, on: w8.on }) }
})

vi.mock('@/features/overview/api/useSystemHealth.js', () => ({
  useSystemHealth: () => ({ data: { components: [] }, isPending: false, isError: false }),
}))

vi.mock('@/shared/config/oidc.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, loadSignInOptions: async () => ({ sso_enabled: false, sso_unknown: false }) }
})

const { default: HealthPage } = await import('./HealthPage.jsx')

const STARTED = '2026-12-20T10:15:00Z'
const check = (id, title, status, extra = {}) => ({ id, title, status, detail: `${title} detail`, fix: '', ...extra })
const result = (checks, extra = {}) => ({
  available: true,
  report: { version: 1, started_at: STARTED, duration_ms: 1200, layout: 'standard', summary: {}, checks, ...extra },
})

let selftestAnswer = null

function mockApi() {
  vi.spyOn(api, 'get').mockImplementation((url) => {
    if (url === '/admin/selftest/last') return Promise.resolve({ data: selftestAnswer })
    return Promise.reject({ response: { status: 404 } })
  })
  vi.spyOn(api, 'post').mockResolvedValue({ data: {} })
}

async function renderCard() {
  const m = await mountForTest(
    <ToastProvider>
      <HealthPage />
    </ToastProvider>,
  )
  await settle(6)
  const heading = [...m.host.querySelectorAll('h2')].find((h) => h.textContent.trim() === i18n.t('healthPage.selfTestTitle'))
  expect(heading, 'self-test card heading').toBeTruthy()
  const card = heading.closest('section')
  expect(card, 'self-test card').toBeTruthy()
  return { m, card, text: card.textContent.replace(/\s+/g, ' ') }
}

const NO_RESULT = /No self-test result on this box yet/
const UNREADABLE = /The last self-test result cannot be read/
const ALL_PASSED = /All checks passed/

describe.each([
  ['W8 console off', false],
  ['W8 console on', true],
])('Health self-test card reads the real answer (%s)', (_label, on) => {
  beforeEach(() => {
    w8.on = on
    authState.isSuperadmin = false
    mockApi()
  })
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('available: false says there is no result yet, never "passed"', async () => {
    selftestAnswer = { available: false, report: null, reason: 'no_report' }
    const { m, text } = await renderCard()
    expect(text).toMatch(NO_RESULT)
    expect(text).not.toMatch(/passed/i)
    expect(text).not.toMatch(UNREADABLE)
    await m.unmount()
  })

  it('available: false with the results folder missing says why in plain words', async () => {
    selftestAnswer = { available: false, report: null, reason: 'state_dir_missing' }
    const { m, text } = await renderCard()
    expect(text).toMatch(NO_RESULT)
    expect(text).toMatch(/cannot see the folder where the self-test saves its results/)
    expect(text).not.toMatch(/passed/i)
    expect(text).not.toContain('state_dir_missing')
    await m.unmount()
  })

  it('available: false with an unknown reason never echoes the server text', async () => {
    selftestAnswer = { available: false, report: null, reason: 'Disk <b>exploded</b> at /var/lib' }
    const { m, text } = await renderCard()
    expect(text).toMatch(NO_RESULT)
    expect(text).not.toContain('exploded')
    expect(text).not.toContain('/var/lib')
    expect(text).not.toMatch(/passed/i)
    await m.unmount()
  })

  it('one fail and one warn: both named by title, nothing says "passed"', async () => {
    selftestAnswer = result([
      check('svc.redis', 'Redis answers', 'pass'),
      check('policy.store', 'Policy store answers', 'fail', { fix: 'Restart the policy store' }),
      check('clock.ntp', 'Clock in sync', 'warn'),
    ])
    const { m, text } = await renderCard()
    expect(text).toContain('Policy store answers')
    expect(text).toContain('Clock in sync')
    expect(text).toMatch(/Failed/)
    expect(text).toMatch(/Warning/)
    expect(text).not.toMatch(/passed/i)
    expect(text).not.toMatch(UNREADABLE)
    await m.unmount()
  })

  it('all pass: says all checks passed, with the real run time', async () => {
    selftestAnswer = result([check('a', 'Redis answers', 'pass'), check('b', 'Policy store answers', 'pass')])
    const { m, text } = await renderCard()
    expect(text).toMatch(ALL_PASSED)
    expect(text).toContain(new Date(STARTED).toLocaleString())
    expect(text).not.toMatch(NO_RESULT)
    await m.unmount()
  })

  it('a skip among passes is named "not checked", never "All checks passed"', async () => {
    selftestAnswer = result([
      check('a', 'Redis answers', 'pass'),
      check('ai.models', 'AI models loaded', 'skip'),
      check('b', 'Policy store answers', 'pass'),
    ])
    const { m, text } = await renderCard()
    expect(text).not.toMatch(ALL_PASSED)
    expect(text).toMatch(/Not checked/)
    expect(text).toContain('AI models loaded')
    await m.unmount()
  })

  it('an empty checks list is not "passed"', async () => {
    selftestAnswer = result([])
    const { m, text } = await renderCard()
    expect(text).not.toMatch(/passed/i)
    expect(text).toMatch(/The last self-test ran no checks/)
    await m.unmount()
  })

  it('the time is the report started_at, or nothing (no placeholder, no Invalid Date)', async () => {
    selftestAnswer = result([check('a', 'Clock in sync', 'warn')], { started_at: undefined })
    let r = await renderCard()
    expect(r.text).not.toMatch(/Last run/)
    expect(r.text).not.toMatch(/Invalid Date/)
    await r.m.unmount()

    selftestAnswer = result([check('a', 'Clock in sync', 'warn')], { started_at: 'not a time' })
    r = await renderCard()
    expect(r.text).not.toMatch(/Last run/)
    expect(r.text).not.toMatch(/Invalid Date/)
    await r.m.unmount()

    // Go zero time (time.Time{} marshals as year 1): not a real run time.
    selftestAnswer = result([check('a', 'Clock in sync', 'warn')], { started_at: '0001-01-01T00:00:00Z' })
    r = await renderCard()
    expect(r.text).not.toMatch(/Last run/)
    await r.m.unmount()
  })

  it.each([
    ['null body', null],
    ['no available field', { report: { checks: [check('a', 'A', 'pass')] } }],
    ['available is not a boolean', { available: 'yes', report: { checks: [check('a', 'A', 'pass')] } }],
    ['report is null', { available: true, report: null }],
    ['report is not an object', { available: true, report: 'all good' }],
    ['report is an array', { available: true, report: [check('a', 'A', 'pass')] }],
    ['checks is not a list', { available: true, report: { started_at: STARTED, checks: { a: 'pass' } } }],
    ['checks missing', { available: true, report: { started_at: STARTED } }],
    ['a check without status', { available: true, report: { checks: [check('a', 'A', 'pass'), { id: 'b', title: 'B' }] } }],
    ['a check that is not an object', { available: true, report: { checks: [check('a', 'A', 'pass'), 'pass'] } }],
    ['an unknown status', { available: true, report: { checks: [check('a', 'A', 'pass'), check('b', 'B', 'ok')] } }],
    ['the old shape (passed: true)', { checks: [{ id: 'a', passed: true }], finished_at: STARTED, outcome: 'ok' }],
  ])('malformed answer (%s) says it cannot be read, never "passed"', async (_name, answer) => {
    selftestAnswer = answer
    const { m, text } = await renderCard()
    expect(text).toMatch(UNREADABLE)
    expect(text).not.toMatch(/passed/i)
    await m.unmount()
  })
})

const AXE = { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] } }
// happy-dom has no layout or CSS: colour contrast stays a manual QA check (as in src/a11y/w8cAxe.test.jsx).
const CANNOT_EVALUATE_HERE = new Set(['color-contrast', 'label-content-name-mismatch'])

const AXE_STATES = [
  ['no result', { available: false, report: null, reason: 'state_dir_missing' }],
  ['fail, warn and not checked', result([check('a', 'Policy store answers', 'fail', { fix: 'Restart the policy store' }), check('b', 'Clock in sync', 'warn'), check('c', 'AI models loaded', 'skip'), check('d', 'Redis answers', 'pass')])],
  ['all passed', result([check('a', 'Redis answers', 'pass')])],
  ['no checks', result([])],
  ['cannot be read', { available: true, report: 'x' }],
]

describe.each([
  ['en-US', 'ltr', 'light'],
  ['en-US', 'ltr', 'dark'],
  ['ar-SA', 'rtl', 'light'],
  ['ar-SA', 'rtl', 'dark'],
])('Health self-test card axe WCAG 2.2 A/AA (%s, %s, %s)', (lang, dir, theme) => {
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
  beforeEach(() => {
    w8.on = false
    authState.isSuperadmin = true
    mockApi()
  })
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it.each(AXE_STATES)('%s: zero violations', async (_name, answer) => {
    selftestAnswer = answer
    const { m, card } = await renderCard()
    expect(card.querySelector('[data-selftest-state]'), 'state marker').toBeTruthy()
    const r = await axe.run(card, AXE)
    expect(r.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.html.slice(0, 120)) }))).toEqual([])
    expect(r.incomplete.filter((v) => !CANNOT_EVALUATE_HERE.has(v.id)).map((v) => v.id)).toEqual([])
    await m.unmount()
  })
})

describe('Health self-test strings (en-US, fr-FR, ar-SA)', () => {
  const KEYS = [
    'selfTestNoResult',
    'selfTestReasonNoReport',
    'selfTestReasonStateDirMissing',
    'selfTestUnreadable',
    'selfTestNoChecks',
    'selfTestLastRun',
    'selfTestFailedTitle',
    'selfTestWarnTitle',
    'selfTestSkippedTitle',
    'selfTestAskSuperadmin',
  ]
  it('every new key exists in the three locales, Arabic is not a copy', () => {
    for (const k of KEYS) {
      const en = i18n.getFixedT('en-US')(`healthPage.${k}`)
      const fr = i18n.getFixedT('fr-FR')(`healthPage.${k}`)
      const ar = i18n.getFixedT('ar-SA')(`healthPage.${k}`)
      expect(en, `en ${k}`).not.toBe(`healthPage.${k}`)
      expect(fr, `fr ${k}`).not.toBe(en)
      expect(ar, `ar ${k}`).not.toBe(en)
      expect(ar, `ar ${k}`).not.toBe(fr)
      expect(ar, `ar ${k} is Arabic script`).toMatch(/[؀-ۿ]/)
    }
    expect(i18n.getFixedT('en-US')('healthPage.selfTestLastRun')).toContain('{{when}}')
  })
})
