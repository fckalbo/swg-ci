// @vitest-environment happy-dom
/**
 * W6F AI-WEIGHTS R3e: the Overview strip's AI check is never green while Health cannot measure the AI
 * checks (Triton row unknown / ai_checks_not_measured: Prometheus did not answer). The sidecar sends
 * models_ready null + models_state not_measured; the strip also reads the Triton row itself.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

let health = {}

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url === '/api/dashboard/system-health') return { data: health }
      throw new Error(`unexpected GET ${url}`)
    }),
  },
}))

const { default: WidgetBody } = await import('./WidgetBody.jsx')

afterEach(() => {
  document.body.innerHTML = ''
})

const STRIP = [{ id: 'ai_check', route: 'GET /api/dashboard/system-health', state: 'available' }]
const here = dirname(fileURLToPath(import.meta.url))
const overview = (loc) =>
  JSON.parse(readFileSync(join(here, '../../../i18n/locales', loc, 'overview.json'), 'utf8')).console.health.detail

async function aiItem() {
  const m = await mountForTest(<WidgetBody widget={{ id: 'health.strip', state: 'available' }} healthStrip={STRIP} />)
  await settle(4)
  return { m, li: m.host.querySelector('li[data-status]') }
}

const unmeasuredRow = { id: 'triton', status: 'unknown', detail: 'ai_checks_not_measured' }

describe('Overview AI check while the AI checks are not measured (W6F AI-WEIGHTS R3e)', () => {
  it('the sidecar says not measured: the strip says not measured, in words, never green', async () => {
    health = { components: [unmeasuredRow], models_ready: null, models_state: 'not_measured', models_detail: 'ai_checks_not_measured' }
    const { m, li } = await aiItem()
    expect(li.getAttribute('data-status')).toBe('not-measured')
    expect(li.innerHTML).not.toMatch(/bg-allow/)
    expect(li.textContent).toContain(overview('en-US').aiNotMeasured)
    expect(li.textContent).not.toContain('ai_checks_not_measured')
    await m.unmount()
  })

  it('an older sidecar that still says ready: the unknown Triton row wins, never green', async () => {
    health = { components: [unmeasuredRow], models_ready: true, models_state: 'ready' }
    const { m, li } = await aiItem()
    expect(li.getAttribute('data-status')).toBe('not-measured')
    expect(li.innerHTML).not.toMatch(/bg-allow/)
    await m.unmount()
  })

  it('measured and ready stays ok', async () => {
    health = { components: [{ id: 'triton', status: 'healthy' }], models_ready: true, models_state: 'ready' }
    const { m, li } = await aiItem()
    expect(li.getAttribute('data-status')).toBe('ok')
    await m.unmount()
  })

  it.each(['en-US', 'fr-FR', 'ar-SA'])('%s has plain text for it', (loc) => {
    const text = overview(loc).aiNotMeasured
    expect(typeof text).toBe('string')
    expect(text.length).toBeGreaterThan(20)
    expect(text).not.toMatch(/ai_checks|models_|Prometheus_/)
    if (loc !== 'en-US') expect(text).not.toBe(overview('en-US').aiNotMeasured)
  })
})
