// @vitest-environment happy-dom
import { act } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, pressKey } from '@/shared/lib/mountForTest.jsx'
import WidgetShell from './WidgetShell.jsx'

afterEach(() => {
  document.body.innerHTML = ''
  document.documentElement.removeAttribute('dir')
})

function editing(over = {}) {
  return {
    picked: false,
    position: 2,
    total: 5,
    sizes: ['S', 'M'],
    onPickUp: vi.fn(),
    onMove: vi.fn(),
    onDrop: vi.fn(),
    onCancel: vi.fn(),
    onResize: vi.fn(),
    onRemove: vi.fn(),
    ...over,
  }
}

describe('WidgetShell (spec §3.2, §6 amendment)', () => {
  it('is a section labelled by its h2 and opens its page', async () => {
    const m = await mountForTest(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" meta="Database" href="/activity">
        <p>body</p>
      </WidgetShell>,
    )
    const section = m.host.querySelector('section')
    const h2 = document.getElementById(section.getAttribute('aria-labelledby'))
    expect(h2.tagName).toBe('H2')
    expect(h2.textContent).toBe('Web requests')
    expect(m.host.querySelector('a[href="/activity"]')).toBeTruthy()
    expect(m.host.querySelector('[data-widget-meta]').textContent).toContain('Database')
    await m.unmount()
  })

  it('Space picks up, arrows move, Space drops, Esc cancels (keyboard, no drag)', async () => {
    const e = editing()
    const m = await mountForTest(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" editing={e}>
        <p>body</p>
      </WidgetShell>,
    )
    const handle = buttonsNamed(m.host, /^Move Web requests/)[0]
    await pressKey(handle, ' ')
    expect(e.onPickUp).toHaveBeenCalled()
    await m.rerender(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" editing={{ ...e, picked: true }}>
        <p>body</p>
      </WidgetShell>,
    )
    const picked = buttonsNamed(m.host, /^Move Web requests/)[0]
    expect(picked.getAttribute('aria-pressed')).toBe('true')
    await pressKey(picked, 'ArrowDown')
    await pressKey(picked, 'ArrowUp')
    expect(e.onMove.mock.calls).toEqual([[1], [-1]])
    await pressKey(picked, ' ')
    expect(e.onDrop).toHaveBeenCalled()
    await pressKey(picked, 'Escape')
    expect(e.onCancel).toHaveBeenCalled()
    await m.unmount()
  })

  it('arrows do nothing before pick-up (no fight with page scroll)', async () => {
    const e = editing()
    const m = await mountForTest(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" editing={e}>
        <p>body</p>
      </WidgetShell>,
    )
    await pressKey(buttonsNamed(m.host, /^Move Web requests/)[0], 'ArrowDown')
    expect(e.onMove).not.toHaveBeenCalled()
    await m.unmount()
  })

  it('left / right follow the reading direction (swap in RTL)', async () => {
    document.documentElement.setAttribute('dir', 'rtl')
    const e = editing({ picked: true })
    const m = await mountForTest(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" editing={e}>
        <p>body</p>
      </WidgetShell>,
    )
    const handle = buttonsNamed(m.host, /^Move Web requests/)[0]
    await pressKey(handle, 'ArrowLeft')
    await pressKey(handle, 'ArrowRight')
    expect(e.onMove.mock.calls).toEqual([[1], [-1]])
    await m.unmount()
  })

  it('size is a radiogroup limited to the allowed sizes, moved with arrows', async () => {
    const e = editing()
    const m = await mountForTest(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" editing={e}>
        <p>body</p>
      </WidgetShell>,
    )
    const group = m.host.querySelector('[role="radiogroup"]')
    const radios = [...group.querySelectorAll('[role="radio"]')]
    expect(radios.map((r) => r.textContent)).toEqual(['S', 'M'])
    expect(radios[0].getAttribute('aria-checked')).toBe('true')
    act(() => radios[0].focus())
    await pressKey(radios[0], 'ArrowRight')
    expect(e.onResize).toHaveBeenCalledWith('M')
    await m.unmount()
  })

  it('Remove hands off to the page (which confirms)', async () => {
    const e = editing()
    const m = await mountForTest(
      <WidgetShell widgetId="kpi.requests" size="S" title="Web requests" editing={e}>
        <p>body</p>
      </WidgetShell>,
    )
    await click(buttonsNamed(m.host, /^Remove Web requests/)[0])
    expect(e.onRemove).toHaveBeenCalled()
    await m.unmount()
  })
})
