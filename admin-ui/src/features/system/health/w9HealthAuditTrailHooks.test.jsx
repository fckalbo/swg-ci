// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'
import { api } from '@/shared/lib/api.js'

/**
 * W9 item 9 (#348), same rule as w9HealthSelfTestHooks.test.jsx for SelfTestCard:
 * AuditTrailIncompleteCard must call every hook before it returns null for a caller without audit
 * access, so audit access changing after the first render (auth loads, the role changes) never
 * changes the hook count ("Rendered more/fewer hooks than during the previous render").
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

function auditTrailCard(host) {
  const title = i18n.t('health.auditTrail.incomplete.title')
  return [...host.querySelectorAll('*')].find((el) => el.children.length === 0 && el.textContent.trim() === title) || null
}

let consoleErrors
let get
beforeEach(() => {
  consoleErrors = []
  vi.spyOn(console, 'error').mockImplementation((...args) => {
    consoleErrors.push(args.map((a) => (a instanceof Error ? a.message : String(a))).join(' '))
  })
  get = vi.spyOn(api, 'get').mockImplementation((url) => {
    if (url === '/admin/audit/verify') {
      return Promise.resolve({
        data: { status: 'incomplete', incomplete_started: [{ seq: 7, action: 'policy.update', at: '2026-12-01T10:00:00Z' }] },
      })
    }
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

const verifyReads = () => get.mock.calls.filter(([u]) => u === '/admin/audit/verify').length

describe('AuditTrailIncompleteCard keeps the same hooks when audit access changes', () => {
  it('audit access off, then on, then off: no hook error, the card follows access', async () => {
    authState.canAuditRead = false
    const m = await mountForTest(tree())
    await settle(6)
    expect(auditTrailCard(m.host)).toBeNull()
    expect(verifyReads(), 'no read while not offered').toBe(0)

    authState.canAuditRead = true
    let thrown = await rerender(m)
    expect(thrown?.message ?? null).toBeNull()
    expect(consoleErrors.filter((e) => HOOK_ERROR.test(e))).toEqual([])
    expect(auditTrailCard(m.host), 'card after audit access is granted').toBeTruthy()
    expect(verifyReads()).toBeGreaterThan(0)

    authState.canAuditRead = false
    thrown = await rerender(m)
    expect(thrown?.message ?? null).toBeNull()
    expect(consoleErrors.filter((e) => HOOK_ERROR.test(e))).toEqual([])
    expect(auditTrailCard(m.host)).toBeNull()
    expect(m.host.textContent.length, 'the rest of the Health page still renders').toBeGreaterThan(0)
    await m.unmount()
  })
})
