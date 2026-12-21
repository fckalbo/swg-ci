// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { click, mountForTest } from '@/shared/lib/mountForTest.jsx'
import { KpiTile } from './KpiTile.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('KpiTile states (W8C spec §3.1, §9)', () => {
  it('not-measured says so and never shows a digit, even when a value is passed', async () => {
    const m = await mountForTest(
      <KpiTile label="Data sent per user" value={12345} state="not-measured" source="database" reason="bytes dropped" />,
    )
    const main = m.host.querySelector('[data-kpi-main]')
    expect(main.textContent).toContain('Not measured')
    expect(main.textContent).not.toMatch(/\d/)
    expect(m.host.querySelector('[data-state="not-measured"]')).toBeTruthy()
    // The server reason stays behind "Why?" (help text), never in the value slot.
    expect(m.host.querySelector('details')?.textContent).toContain('bytes dropped')
    await m.unmount()
  })

  it('empty shows a measured 0 and the "Measured" hint', async () => {
    const m = await mountForTest(<KpiTile label="Web requests" state="empty" source="database" />)
    expect(m.host.querySelector('[data-kpi-value]').textContent.trim()).toBe('0')
    expect(m.host.textContent).toMatch(/Measured/)
    await m.unmount()
  })

  it('error keeps the label, shows Retry and calls onRetry', async () => {
    const onRetry = vi.fn()
    const m = await mountForTest(<KpiTile label="Blocked" state="error" source="database" onRetry={onRetry} />)
    expect(m.host.textContent).toContain('Blocked')
    expect(m.host.textContent).toContain('Could not load')
    expect(m.host.querySelector('[data-kpi-value]')).toBeNull()
    const retry = [...m.host.querySelectorAll('button')].find((b) => /Retry/.test(b.textContent))
    expect(retry).toBeTruthy()
    await click(retry)
    expect(onRetry).toHaveBeenCalledTimes(1)
    await m.unmount()
  })

  it('names its source and the time of the last good data', async () => {
    const m = await mountForTest(
      <KpiTile label="Blocked" value="3,912" state="default" source="database" asOf="2026-12-21T14:05:00Z" />,
    )
    const meta = m.host.querySelector('[data-kpi-source]')
    expect(meta.textContent).toContain('Database')
    expect(meta.textContent).toMatch(/as of/)
    await m.unmount()
  })

  it('loading never shows a number', async () => {
    const m = await mountForTest(<KpiTile label="Blocked" value={5} state="loading" source="database" />)
    expect(m.host.querySelector('[data-kpi-value]')).toBeNull()
    expect(m.host.textContent).toMatch(/Loading/)
    await m.unmount()
  })

  it('keeps the old call shape (no state) working', async () => {
    const m = await mountForTest(<KpiTile label="Old" value="7" />)
    expect(m.host.querySelector('[data-kpi-value]').textContent).toBe('7')
    await m.unmount()
  })
})
