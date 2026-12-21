// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

let upstream = { status: 'not_set_up', plane: 'data', checked_at: null, source: 'synthetic_gateway_probe' }

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/api/dashboard/system-health') {
        return {
          data: {
            components: [
              { id: 'envoy_a', status: 'healthy' },
              { id: 'envoy_b', status: 'unhealthy' },
            ],
            models_ready: true,
            upstream,
          },
        }
      }
      throw new Error(`unexpected GET ${url}`)
    }),
  },
}))

const { default: WidgetBody } = await import('./WidgetBody.jsx')

afterEach(() => {
  document.body.innerHTML = ''
})

const STRIP = [
  { id: 'gateways', route: 'GET /api/dashboard/system-health', state: 'available' },
  { id: 'upstream', route: null, state: 'not-measured', notMeasured: 'Check not set up (B10)' },
  { id: 'db_replica', route: null, state: 'not-measured', notMeasured: 'no exporter (B11)' },
]

const item = (host, id) => [...host.querySelectorAll('li[data-status]')][STRIP.findIndex((s) => s.id === id)]

describe('Health strip widget (server-composed items, spec §3.11 / R5)', () => {
  it('reads Internet / upstream from the probe status: not set up stays grey, never green', async () => {
    upstream = { status: 'not_set_up', plane: 'data', checked_at: null }
    const m = await mountForTest(<WidgetBody widget={{ id: 'health.strip', state: 'available' }} healthStrip={STRIP} />)
    await settle(4)
    const up = item(m.host, 'upstream')
    expect(up.getAttribute('data-status')).toBe('not-set-up')
    expect(up.innerHTML).not.toMatch(/bg-allow/)
    expect(up.querySelector('[data-plane]').textContent).toBe('Data plane')
    await m.unmount()
  })

  it('shows Reachable only when the probe answered ok', async () => {
    upstream = { status: 'ok', plane: 'data', checked_at: '2026-12-21T14:00:00Z' }
    const m = await mountForTest(<WidgetBody widget={{ id: 'health.strip', state: 'available' }} healthStrip={STRIP} />)
    await settle(4)
    const up = item(m.host, 'upstream')
    expect(up.getAttribute('data-status')).toBe('ok')
    expect(up.textContent).toContain('Reachable')
    await m.unmount()
  })

  it('counts gateways n of m, keeps the database replica not measured', async () => {
    const m = await mountForTest(<WidgetBody widget={{ id: 'health.strip', state: 'available' }} healthStrip={STRIP} />)
    await settle(4)
    const gw = item(m.host, 'gateways')
    expect(gw.getAttribute('data-status')).toBe('warning')
    expect(gw.textContent).toContain('1 of 2 up')
    expect(item(m.host, 'db_replica').getAttribute('data-status')).toBe('not-measured')
    await m.unmount()
  })
})
