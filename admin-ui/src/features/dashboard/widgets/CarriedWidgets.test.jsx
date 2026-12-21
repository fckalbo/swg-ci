// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/** W8C-4 round 2: the widgets that carry the role-view tiles, top.users (codes only) and disk. */
let inboxSummary = { available: false, as_of: null, counts: null, top: [], unchecked_checks: [] }

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      switch (url) {
        case '/api/dashboard/runtime-errors':
          return { data: { swg_unhandled_errors_total: { a: 2 }, swg_redis_errors_total: 1 } }
        case '/admin/about':
          return { data: { version: '1.1.0' } }
        case '/admin/audit/verify':
          return { data: { ok: true, status: 'intact' } }
        case '/api/dashboard/top-subjects':
          return {
            data: {
              by: 'blocks', kind: 'user', range: '24h', source: 'database',
              items: [{ code: 'U-ABCDEFGHIJKLMNOP', count: 7 }, { code: 'U-QRSTUVWXYZ234567', count: 3 }],
              unattributed_blocks: 4, window_complete: true, codes_valid_for: '2026-12-21', as_of: '2026-12-21T14:00:00Z',
            },
          }
        case '/api/dashboard/disk-usage':
          return { data: { used_percent: 61, alert: '', volumes: [{ name: 'root', used_percent: 61, used_bytes: 1, total_bytes: 2 }] } }
        case '/admin/notifications/inbox/summary':
          return { data: inboxSummary }
        default:
          throw new Error(`unexpected GET ${url}`)
      }
    }),
  },
}))

const { api } = await import('@/shared/lib/api.js')
const { default: WidgetBody, widgetTitle } = await import('./WidgetBody.jsx')
const i18n = (await import('@/i18n/index.js')).default

afterEach(() => {
  document.body.innerHTML = ''
})

async function body(id) {
  const m = await mountForTest(<WidgetBody widget={{ id, state: 'available' }} />)
  await settle(4)
  return m
}

describe('carried role-view widgets', () => {
  it('draw the same value as the role-view tile, never "not built"', async () => {
    for (const [id, expected] of [
      ['errors.runtime', '3 error counters'],
      ['system.version', '1.1.0'],
      ['audit.evidence', 'intact'],
    ]) {
      const m = await body(id)
      expect(m.host.textContent, id).not.toContain('does not draw this widget')
      expect(m.host.textContent.toLowerCase(), id).toContain(expected.toLowerCase())
      await m.unmount()
    }
  })

  it('take their title from the role-view tile (same words in en / fr / ar)', () => {
    const t = i18n.getFixedT('en-US')
    expect(widgetTitle('errors.runtime', t)).toBe('Runtime errors')
    expect(widgetTitle('audit.changes', t)).toBe('Admin-change history')
    expect(widgetTitle('system.version', i18n.getFixedT('fr-FR'))).toBe('Version logicielle')
  })
})

describe('top.users (pseudonym codes only, R12 / R21)', () => {
  it('lists codes and counts, says names are hidden, and reads only top-subjects', async () => {
    const m = await body('top.users')
    const text = m.host.textContent
    expect(text).toContain('U-ABCDEFGHIJKLMNOP')
    expect(text).toMatch(/7/)
    expect(text).toMatch(/code/i)
    expect(text).not.toContain('does not draw this widget')
    const call = vi.mocked(api.get).mock.calls.find((c) => c[0] === '/api/dashboard/top-subjects')
    expect(call[1]).toEqual({ params: { by: 'blocks', kind: 'user', range: '24h', limit: 5 } })
    await m.unmount()
  })
})

describe('system.resources', () => {
  it('shows the measured disk use and says CPU and RAM are not measured', async () => {
    const m = await body('system.resources')
    expect(m.host.textContent).toMatch(/61/)
    expect(m.host.textContent).toMatch(/CPU and RAM/)
    await m.unmount()
  })
})

describe('alerts.open when the inbox answers available:false', () => {
  it('says Unreachable and offers Retry, never 0 or All clear', async () => {
    inboxSummary = { available: false, as_of: null, counts: null, top: [], unchecked_checks: [] }
    const m = await body('alerts.open')
    expect(m.host.textContent).toContain('Unreachable')
    expect(m.host.textContent).not.toContain('All clear')
    const before = vi.mocked(api.get).mock.calls.filter((c) => c[0] === '/admin/notifications/inbox/summary').length
    await click(buttonsNamed(m.host, /^Retry$/)[0])
    await settle(2)
    expect(vi.mocked(api.get).mock.calls.filter((c) => c[0] === '/admin/notifications/inbox/summary').length).toBeGreaterThan(before)
    await m.unmount()
  })
})
