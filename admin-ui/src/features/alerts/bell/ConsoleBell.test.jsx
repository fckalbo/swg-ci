// @vitest-environment happy-dom
import { act } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: vi.fn() }))

const SUMMARY = {
  available: true,
  as_of: '2026-12-21T14:01:00Z',
  stale: false,
  scope: 'all',
  counts: { open: { critical: 1, warning: 0, info: 0 }, badge: 1, acked: 0, by_category: {} },
  mine: { unread: 1, snoozed: 0 },
  top: [{ id: 'c1', title: 'Internet line unreachable', severity: 'critical', state: 'open', category: 'system', source: 'alertmanager', read: false }],
  unchecked_checks: [],
}
const LIST = {
  available: true,
  scope: 'all',
  counts: { critical: 1 },
  items: [
    { id: 'c1', title: 'Internet line unreachable', severity: 'critical', state: 'open', category: 'system', source: 'alertmanager', read: false, count: 1 },
    { id: 's1', title: 'Look-alike site blocked', severity: 'warning', state: 'open', category: 'security', source: 'policy', read: true, count: 1 },
  ],
}

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/admin/notifications/inbox/summary') return { data: SUMMARY }
      if (url === '/admin/notifications/inbox') return { data: LIST }
      throw new Error(`unexpected GET ${url}`)
    }),
    post: vi.fn(async (url, body) => ({ data: { ok: true, url, body } })),
    delete: vi.fn(async () => ({ data: {} })),
  },
}))

const { useAuth } = await import('@/app/AuthContext.jsx')
const { api } = await import('@/shared/lib/api.js')
const { default: ConsoleBell } = await import('./ConsoleBell.jsx')

const ADMIN = { isAdmin: true, isSuperadmin: false, canAuditRead: true, canPolicyEdit: true, roles: ['admin'] }
const AUDITOR = { isAdmin: false, isSuperadmin: false, canAuditRead: true, canPolicyEdit: false, roles: ['auditor'] }
const SOC = { isAdmin: false, isSuperadmin: false, canAuditRead: false, canPolicyEdit: false, isSocAnalyst: true, roles: ['soc_analyst'] }

beforeEach(() => {
  vi.mocked(api.get).mockClear()
  vi.mocked(api.post).mockClear()
})
afterEach(() => {
  document.body.innerHTML = ''
})

const gets = () => vi.mocked(api.get).mock.calls.map((c) => c[0])

describe('ConsoleBell end-to-end against the W8C-1 inbox (mocked HTTP)', () => {
  it('polls only the summary until the panel opens, then loads the list', async () => {
    vi.mocked(useAuth).mockReturnValue(ADMIN)
    const m = await mountForTest(<ConsoleBell />)
    await settle()
    expect(gets()).toEqual(['/admin/notifications/inbox/summary'])
    const bell = m.host.querySelector('button[aria-haspopup="dialog"]')
    expect(bell.getAttribute('aria-label')).toBe('1 open alert, worst: critical')
    await click(bell)
    await settle()
    expect(gets()).toContain('/admin/notifications/inbox')
    const listCall = vi.mocked(api.get).mock.calls.find((c) => c[0] === '/admin/notifications/inbox')
    expect(listCall[1]).toEqual({ params: { state: 'open,acknowledged' } })
    expect(document.body.querySelector('[role="dialog"]').textContent).toContain('Look-alike site blocked')
    await m.unmount()
  })

  it('snooze posts 1h for me only, and refreshes the inbox family', async () => {
    vi.mocked(useAuth).mockReturnValue(ADMIN)
    const m = await mountForTest(<ConsoleBell />)
    await settle()
    await click(m.host.querySelector('button[aria-haspopup="dialog"]'))
    await settle()
    const before = gets().filter((u) => u === '/admin/notifications/inbox/summary').length
    const row = document.body.querySelector('li[data-alert-id="s1"]')
    await click(buttonsNamed(row, /More actions/)[0])
    await click(buttonsNamed(row, /1 hour/)[0])
    await settle()
    expect(vi.mocked(api.post)).toHaveBeenCalledWith('/admin/notifications/inbox/s1/snooze', { for: '1h' })
    const after = gets().filter((u) => u === '/admin/notifications/inbox/summary').length
    expect(after).toBeGreaterThan(before)
    await m.unmount()
  })

  it('admin sees acknowledge in the detail; auditor does not', async () => {
    for (const [auth, expected] of [
      [ADMIN, 1],
      [AUDITOR, 0],
    ]) {
      vi.mocked(useAuth).mockReturnValue(auth)
      const m = await mountForTest(<ConsoleBell />)
      await settle()
      await click(m.host.querySelector('button[aria-haspopup="dialog"]'))
      await settle()
      await click(document.body.querySelector('li[data-alert-id="c1"] [data-alert-open]'))
      await settle()
      expect(buttonsNamed(document.body, /I'm on it/).length).toBe(expected)
      await act(async () => {})
      await m.unmount()
      document.body.innerHTML = ''
    }
  })

  it('opening an unread row marks it read for me', async () => {
    vi.mocked(useAuth).mockReturnValue(AUDITOR)
    const m = await mountForTest(<ConsoleBell />)
    await settle()
    await click(m.host.querySelector('button[aria-haspopup="dialog"]'))
    await settle()
    await click(document.body.querySelector('li[data-alert-id="c1"] [data-alert-open]'))
    await settle()
    expect(vi.mocked(api.post).mock.calls.map((c) => c[0])).toContain('/admin/notifications/inbox/c1/read')
    await m.unmount()
  })

  it('follows the shared shell gate: hidden (and no request) where the shell does not offer the bell', async () => {
    const { shellSurfaceAccess } = await import('@/app/shellSurfaceAccess.js')
    vi.mocked(useAuth).mockReturnValue(SOC)
    const m = await mountForTest(<ConsoleBell />)
    await settle()
    const offered = shellSurfaceAccess(SOC).notificationBell
    expect(Boolean(m.host.querySelector('button[aria-haspopup="dialog"]'))).toBe(offered)
    if (!offered) expect(gets()).toEqual([])
    await m.unmount()
  })
  it('inbox answers available:false: no count on the bell, the panel says unreachable, Retry asks again', async () => {
    vi.mocked(useAuth).mockReturnValue(ADMIN)
    const DOWN = { available: false, as_of: null, stale: false, scope: 'all', counts: null, mine: null, top: [], unchecked_checks: [] }
    vi.mocked(api.get).mockImplementation(async (url) => {
      if (url === '/admin/notifications/inbox/summary') return { data: DOWN }
      if (url === '/admin/notifications/inbox') return { data: { available: false, scope: 'all', counts: null, items: [] } }
      throw new Error(`unexpected GET ${url}`)
    })
    try {
      const m = await mountForTest(<ConsoleBell />)
      await settle()
      const bell = m.host.querySelector('button[aria-haspopup="dialog"]')
      expect(m.host.querySelector('[data-bell-badge]')).toBeNull()
      expect(bell.getAttribute('aria-label')).toBe('Alerts: Unreachable')
      await click(bell)
      await settle()
      const panel = document.body.querySelector('[role="dialog"]')
      expect(panel.textContent).toContain('Unreachable')
      expect(panel.textContent).not.toContain('All clear')
      const before = gets().filter((u) => u === '/admin/notifications/inbox/summary').length
      await click(buttonsNamed(panel, /^Retry$/)[0])
      await settle()
      expect(gets().filter((u) => u === '/admin/notifications/inbox/summary').length).toBeGreaterThan(before)
      await m.unmount()
    } finally {
      vi.mocked(api.get).mockImplementation(async (url) => {
        if (url === '/admin/notifications/inbox/summary') return { data: SUMMARY }
        if (url === '/admin/notifications/inbox') return { data: LIST }
        throw new Error(`unexpected GET ${url}`)
      })
    }
  })
})
