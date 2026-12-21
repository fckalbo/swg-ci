// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/** W8C P4: the Settings hub Alerts row shows an available:false inbox as unreachable, never "0 open". */
const h = vi.hoisted(() => ({ inbox: null, fail: false }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ roles: ['admin'], ...roleFlagsFromRoles(['admin']) }) }
})
vi.mock('@/shared/lib/adminApi.js', () => ({
  getMailStatus: vi.fn(async () => ({})),
  getLicenseStatus: vi.fn(async () => ({})),
  getNotificationInbox: vi.fn(async () => {
    if (h.fail) throw Object.assign(new Error('down'), { response: { status: 503 } })
    return h.inbox
  }),
}))
vi.mock('@/shared/lib/api.js', () => ({ api: { get: vi.fn(async () => ({ data: {} })) } }))

const { default: SettingsHubPage } = await import('./SettingsHubPage.jsx')

afterEach(() => {
  document.body.innerHTML = ''
  h.fail = false
})

async function alertsRow() {
  const m = await mountForTest(<SettingsHubPage />)
  await settle(6)
  const row = m.host.querySelector('a[href="/alerts"]')
  const text = row ? row.textContent : ''
  await m.unmount()
  return text
}

describe('Settings hub Alerts row', () => {
  it('available:false: Unreachable, never 0 open', async () => {
    h.inbox = { available: false, items: [], counts: null }
    const text = await alertsRow()
    expect(text).toContain('Unreachable')
    expect(text).not.toMatch(/(^|[^0-9])0 open/)
  })

  it('a failed read: Unreachable, never 0 open', async () => {
    h.fail = true
    const text = await alertsRow()
    expect(text).toContain('Unreachable')
    expect(text).not.toMatch(/(^|[^0-9])0 open/)
  })

  it('an answered inbox keeps its measured count', async () => {
    h.inbox = { available: true, items: [{ id: 'a' }, { id: 'b' }], counts: { warning: 2 } }
    expect(await alertsRow()).toMatch(/(^|[^0-9])2 open/)
  })
})
