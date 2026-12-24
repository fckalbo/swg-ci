// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'
import { api } from '@/shared/lib/api.js'

/**
 * W9 item 9, lead review of 8d333b87: SelfTestCard returned null when the self-test was not offered
 * BEFORE calling useMutation, so the hook count changed when auth changed after the first render (auth
 * loads, or the role changes) and React threw "Rendered more/fewer hooks than during the previous
 * render". Every hook must run first; the query stays `enabled: offered` so nothing is fetched.
 */

const authState = { hydrated: true, user: { username: 'u' }, isAdmin: false, isSuperadmin: false, canAuditRead: false, canPolicyEdit: false }
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => authState }))
vi.mock('@/features/overview/api/useSystemHealth.js', () => ({
  useSystemHealth: () => ({ data: { components: [] }, isPending: false, isError: false }),
}))
vi.mock('@/shared/config/oidc.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, loadSignInOptions: async () => ({ sso_enabled: false, sso_unknown: false }) }
})

const { default: HealthPage } = await import('./HealthPage.jsx')

const tree = () => (
  <ToastProvider>
    <HealthPage />
  </ToastProvider>
)

const HOOK_ERROR = /Rendered (more|fewer) hooks|change in the order of Hooks/

function selfTestCard(host) {
  const h = [...host.querySelectorAll('h2')].find((el) => el.textContent.trim() === i18n.t('healthPage.selfTestTitle'))
  return h ? h.closest('section') : null
}

let consoleErrors
let get
beforeEach(() => {
  consoleErrors = []
  vi.spyOn(console, 'error').mockImplementation((...args) => {
    consoleErrors.push(args.map((a) => (a instanceof Error ? a.message : String(a))).join(' '))
  })
  get = vi.spyOn(api, 'get').mockImplementation((url) => {
    if (url === '/admin/selftest/last') return Promise.resolve({ data: { available: false, report: null, reason: 'no_report' } })
    return Promise.reject({ response: { status: 404 } })
  })
  vi.spyOn(api, 'post').mockResolvedValue({ data: {} })
})
afterEach(() => {
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

/** Rerender, catching a render error React rethrows from act(). */
async function rerender(m) {
  let thrown = null
  try {
    await m.rerender(tree())
    await settle(6)
  } catch (e) {
    thrown = e
  }
  return thrown
}

describe('SelfTestCard keeps the same hooks when "offered" changes', () => {
  it('not offered, then offered: no hook error, the card appears and only then reads the result', async () => {
    authState.canAuditRead = false
    const m = await mountForTest(tree())
    await settle(6)
    expect(selfTestCard(m.host)).toBeNull()
    expect(get.mock.calls.some(([u]) => u === '/admin/selftest/last'), 'no read while not offered').toBe(false)

    authState.canAuditRead = true
    const thrown = await rerender(m)
    expect(thrown?.message ?? null).toBeNull()
    expect(consoleErrors.filter((e) => HOOK_ERROR.test(e))).toEqual([])
    const card = selfTestCard(m.host)
    expect(card, 'card after auth allows it').toBeTruthy()
    expect(card.textContent).toMatch(/No self-test result on this box yet/)
    expect(get.mock.calls.some(([u]) => u === '/admin/selftest/last')).toBe(true)
    await m.unmount()
  })

  it('offered, then not offered: no hook error, the card disappears and the page stays', async () => {
    authState.canAuditRead = true
    const m = await mountForTest(tree())
    await settle(6)
    expect(selfTestCard(m.host)).toBeTruthy()

    authState.canAuditRead = false
    const thrown = await rerender(m)
    expect(thrown?.message ?? null).toBeNull()
    expect(consoleErrors.filter((e) => HOOK_ERROR.test(e))).toEqual([])
    expect(selfTestCard(m.host)).toBeNull()
    expect(m.host.textContent.length, 'the rest of the Health page still renders').toBeGreaterThan(0)
    await m.unmount()
  })
})
