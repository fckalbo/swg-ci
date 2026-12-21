// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest } from '@/shared/lib/mountForTest.jsx'
import AlertGroupHeader from './AlertGroupHeader.jsx'
import AlertRow from './AlertRow.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

const actions = () => ({ markRead: vi.fn(), markUnread: vi.fn(), snooze: vi.fn(async () => {}) })

async function mountRow(item, extra = {}) {
  return mountForTest(
    <ul>
      <AlertRow item={item} onOpen={() => {}} actions={extra.actions ?? actions()} readOnly={false} posinset={1} setsize={1} {...extra} />
    </ul>,
  )
}

const base = { id: 'x1', title: 'Gateway certificate ends in 9 days', severity: 'warning', state: 'open', last_seen: '2026-12-21T12:00:00Z', count: 1 }

describe('AlertRow (spec §3.5, §9)', () => {
  it('has no snooze in the menu for a System alert', async () => {
    const m = await mountRow({ ...base, category: 'system', source: 'certificates', read: true })
    await click(buttonsNamed(m.host, /More actions/)[0])
    expect(buttonsNamed(m.host, /Snooze/).length).toBe(0)
    expect(buttonsNamed(m.host, /Mark unread/).length).toBe(1)
    await m.unmount()
  })

  it('offers snooze 1 hour and 1 day for other sources and sends 1h / 1d', async () => {
    const a = actions()
    const m = await mountRow({ ...base, category: 'security', source: 'policy', read: true }, { actions: a })
    await click(buttonsNamed(m.host, /More actions/)[0])
    const snoozes = buttonsNamed(m.host, /Snooze/)
    expect(snoozes.map((b) => b.textContent)).toEqual(['Snooze for me: 1 hour', 'Snooze for me: 1 day'])
    await click(snoozes[1])
    expect(a.snooze).toHaveBeenCalledWith('x1', '1d')
    await m.unmount()
  })

  it('exposes "unread" as hidden text with a dot', async () => {
    const m = await mountRow({ ...base, category: 'security', source: 'policy', read: false })
    const hidden = m.host.querySelector('.sr-only')
    expect(hidden.textContent).toMatch(/unread/)
    expect(m.host.querySelector('[data-unread-dot]')).toBeTruthy()
    await m.unmount()
  })

  it('never nests interactive elements', async () => {
    const m = await mountRow({ ...base, category: 'security', source: 'policy', read: false })
    await click(buttonsNamed(m.host, /More actions/)[0])
    for (const el of m.host.querySelectorAll('button, a')) {
      expect(el.parentElement.closest('button, a')).toBeNull()
    }
    expect(m.host.querySelector('li').getAttribute('aria-posinset')).toBe('1')
    await m.unmount()
  })

  it('shows who is on it for an acknowledged row', async () => {
    const m = await mountRow({ ...base, state: 'acknowledged', acked_by: 'sara.l', category: 'security', source: 'policy', read: true })
    expect(m.host.textContent).toContain('sara.l is on it')
    await m.unmount()
  })

  it('hides personal actions while read-only', async () => {
    const m = await mountRow({ ...base, category: 'security', source: 'policy', read: true }, { readOnly: true })
    await click(buttonsNamed(m.host, /More actions/)[0])
    expect(buttonsNamed(m.host, /Snooze|Mark (un)?read/).length).toBe(0)
    expect(buttonsNamed(m.host, /Copy link/).length).toBe(1)
    await m.unmount()
  })
})

describe('AlertGroupHeader', () => {
  it('is a heading with a toggle button carrying aria-expanded', async () => {
    const onToggle = vi.fn()
    const m = await mountForTest(<AlertGroupHeader group="resolved" count={4} expanded={false} onToggle={onToggle} />)
    const h = m.host.querySelector('h3')
    const btn = h.querySelector('button')
    expect(btn.getAttribute('aria-expanded')).toBe('false')
    expect(btn.textContent).toContain('Fixed recently')
    expect(btn.textContent).toContain('4')
    await click(btn)
    expect(onToggle).toHaveBeenCalled()
    await m.unmount()
  })
})
