// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { click, mountForTest } from '@/shared/lib/mountForTest.jsx'
import BellButton from './BellButton.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

const summary = (open, available = true) => ({
  available,
  as_of: '2026-12-21T14:01:00Z',
  counts: available ? { open, badge: (open.critical || 0) + (open.warning || 0), acked: 0 } : null,
  top: [],
  unchecked_checks: [],
})

async function mount(s, extra = {}) {
  return mountForTest(<BellButton summary={s} expanded={false} onToggle={() => {}} controlsId="bell-panel" {...extra} />)
}

describe('BellButton (spec §3.3, §6)', () => {
  it('shows no badge at 0 and says "No open alerts"', async () => {
    const m = await mount(summary({ critical: 0, warning: 0, info: 0 }))
    const btn = m.host.querySelector('button')
    expect(m.host.querySelector('[data-bell-badge]')).toBeNull()
    expect(m.host.querySelector('[data-bell-dot]')).toBeNull()
    expect(btn.getAttribute('aria-label')).toBe('No open alerts')
    expect(btn.getAttribute('aria-haspopup')).toBe('dialog')
    expect(btn.getAttribute('aria-expanded')).toBe('false')
    expect(btn.getAttribute('aria-controls')).toBe('bell-panel')
    await m.unmount()
  })

  it('shows a dot and no number for info only', async () => {
    const m = await mount(summary({ critical: 0, warning: 0, info: 2 }))
    expect(m.host.querySelector('[data-bell-badge]')).toBeNull()
    expect(m.host.querySelector('[data-bell-dot]')).toBeTruthy()
    expect(m.host.querySelector('button').textContent).not.toMatch(/\d/)
    await m.unmount()
  })

  it('colours the badge by the worst severity and phrases one / many', async () => {
    let m = await mount(summary({ critical: 1, warning: 0, info: 0 }))
    let badge = m.host.querySelector('[data-bell-badge]')
    expect(badge.textContent).toBe('1')
    expect(badge.getAttribute('data-tone')).toBe('critical')
    expect(m.host.querySelector('button').getAttribute('aria-label')).toBe('1 open alert, worst: critical')
    await m.unmount()

    m = await mount(summary({ critical: 0, warning: 3, info: 5 }))
    badge = m.host.querySelector('[data-bell-badge]')
    expect(badge.textContent).toBe('3')
    expect(badge.getAttribute('data-tone')).toBe('warning')
    expect(m.host.querySelector('button').getAttribute('aria-label')).toBe('3 open alerts, worst: warning')
    await m.unmount()
  })

  it('inbox unreachable (available:false): no number, no dot, says unreachable, never 0 or "No open alerts"', async () => {
    const m = await mount(summary({}, false))
    const btn = m.host.querySelector('button')
    expect(m.host.querySelector('[data-bell-badge]')).toBeNull()
    expect(m.host.querySelector('[data-bell-dot]')).toBeNull()
    expect(btn.getAttribute('aria-label')).toBe('Alerts: Unreachable')
    expect(m.host.querySelector('[role="status"]').textContent).toBe('Alerts: Unreachable')
    expect(btn.textContent).not.toMatch(/\d/)
    await m.unmount()
  })

  it('the first read still pending is "loading", not unreachable', async () => {
    const m = await mount(undefined, { pending: true })
    expect(m.host.querySelector('button').getAttribute('aria-label')).toBe('Loading alerts…')
    await m.unmount()
  })

  it('keeps the phrase in a status region for screen readers', async () => {
    const m = await mount(summary({ critical: 2, warning: 1, info: 0 }))
    const status = m.host.querySelector('[role="status"]')
    expect(status.textContent).toBe('3 open alerts, worst: critical')
    await m.unmount()
  })

  it('calls onToggle', async () => {
    const onToggle = vi.fn()
    const m = await mount(summary({ critical: 0, warning: 0, info: 0 }), { onToggle })
    await click(m.host.querySelector('button'))
    expect(onToggle).toHaveBeenCalled()
    await m.unmount()
  })
})
