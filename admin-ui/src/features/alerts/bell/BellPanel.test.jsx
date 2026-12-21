// @vitest-environment happy-dom
import { act } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, pressKey } from '@/shared/lib/mountForTest.jsx'
import BellPanel from './BellPanel.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

const ITEMS = [
  { id: 'i1', title: 'New agent version available', severity: 'info', state: 'open', category: 'devices', source: 'agent', read: true, last_seen: '2026-12-21T13:00:00Z', count: 1 },
  { id: 'w1', title: 'Gateway certificate ends in 9 days', severity: 'warning', state: 'open', category: 'system', source: 'certificates', read: false, last_seen: '2026-12-21T12:00:00Z', count: 1 },
  { id: 'h1', title: 'Licence check failed', severity: 'warning', state: 'acknowledged', category: 'licence', source: 'licence', acked_by: 'sara', read: true, last_seen: '2026-12-21T11:00:00Z', count: 1 },
  { id: 'c1', title: 'Internet line unreachable', severity: 'critical', state: 'open', category: 'system', source: 'alertmanager', read: false, last_seen: '2026-12-21T14:00:00Z', count: 1 },
  { id: 'd1', title: '1 file flagged (data leak)', severity: 'warning', state: 'open', category: 'dlp', source: 'dlp', read: false, last_seen: '2026-12-21T13:30:00Z', count: 1 },
]

const SUMMARY = {
  available: true,
  as_of: '2026-12-21T14:01:00Z',
  stale: false,
  scope: 'all',
  counts: { open: { critical: 1, warning: 2, info: 1 }, badge: 3, acked: 1, by_category: {} },
  mine: { unread: 3, snoozed: 0 },
  top: [],
  unchecked_checks: [],
}

const actions = () => ({
  markRead: vi.fn(async () => {}),
  markUnread: vi.fn(async () => {}),
  markAllRead: vi.fn(async () => {}),
  snooze: vi.fn(async () => {}),
  ack: vi.fn(async () => {}),
  close: vi.fn(async () => {}),
})

async function mount(props = {}) {
  return mountForTest(
    <BellPanel
      id="bell-panel"
      open
      onClose={props.onClose ?? (() => {})}
      summary={SUMMARY}
      items={ITEMS}
      isError={false}
      isLoading={false}
      canAct
      actions={props.actions ?? actions()}
      {...props}
    />,
  )
}

const dialog = () => document.body.querySelector('[role="dialog"]')
const groupNames = () => [...dialog().querySelectorAll('[data-group]')].map((el) => el.getAttribute('data-group'))
const rowIds = () => [...dialog().querySelectorAll('li[data-alert-id]')].map((el) => el.getAttribute('data-alert-id'))

describe('BellPanel (spec §3.4, §6, §9)', () => {
  it('is a labelled modal dialog and moves focus to its title', async () => {
    const m = await mount()
    const d = dialog()
    expect(d.getAttribute('aria-modal')).toBe('true')
    const title = document.getElementById(d.getAttribute('aria-labelledby'))
    expect(title.textContent).toContain('Alerts')
    expect(document.activeElement).toBe(title)
    await m.unmount()
  })

  it('renders groups in the fixed order with Being handled apart', async () => {
    const m = await mount()
    expect(groupNames()).toEqual(['critical', 'warning', 'info', 'handled'])
    expect(rowIds()).toEqual(['c1', 'w1', 'd1', 'i1', 'h1'])
    await m.unmount()
  })

  it('narrows rows with the source filter', async () => {
    const m = await mount()
    const chip = [...dialog().querySelectorAll('button')].find((b) => b.textContent.trim() === 'Data leak')
    expect(chip).toBeTruthy()
    await click(chip)
    expect(chip.getAttribute('aria-pressed')).toBe('true')
    expect(rowIds()).toEqual(['d1'])
    await m.unmount()
  })

  it('counts open problems apart from info in the header', async () => {
    const m = await mount()
    const header = dialog().querySelector('[data-bell-counts]').textContent
    expect(header).toContain('1 critical')
    expect(header).toContain('2 warning')
    expect(header).toContain('1 info')
    await m.unmount()
  })

  it('empty says All clear only when the inbox answered, and lists unchecked checks', async () => {
    const m = await mount({
      items: [],
      summary: {
        ...SUMMARY,
        counts: { open: { critical: 0, warning: 0, info: 0 }, badge: 0, acked: 0 },
        unchecked_checks: [{ id: 'lookalike', label: 'Look-alike site blocks', reason: 'never_ran' }],
      },
    })
    expect(dialog().textContent).toContain('All clear')
    expect(dialog().textContent).toContain('Look-alike site blocks')
    await m.unmount()
  })

  it('inbox unreachable: says so, offers Retry, never All clear or a zero', async () => {
    const onRetry = vi.fn()
    const m = await mount({ summary: { available: false, as_of: null, counts: null, top: [], unchecked_checks: [] }, items: [], onRetry })
    const text = dialog().textContent
    expect(text).toContain('Unreachable')
    expect(text).toContain('The alert store is not answering')
    expect(text).not.toContain('All clear')
    expect(text).not.toMatch(/No open alerts|\b0 open/)
    const retry = buttonsNamed(dialog(), /^Retry$/)
    expect(retry.length).toBe(1)
    await click(retry[0])
    expect(onRetry).toHaveBeenCalledTimes(1)
    await m.unmount()
  })

  it('store-down: read-only with the time, no All clear, Mark all read disabled, rows kept', async () => {
    const m = await mount({ summary: { available: false, as_of: null, counts: null, top: [], unchecked_checks: [] }, lastGoodAt: '2026-12-21T14:01:00Z' })
    const text = dialog().textContent
    expect(text).toContain('Unreachable')
    expect(text).toMatch(/Read-only for now \(as of \d\d:\d\d\)/)
    expect(text).not.toContain('All clear')
    const markAll = buttonsNamed(dialog(), /Mark all read/)[0]
    expect(markAll.disabled).toBe(true)
    expect(rowIds().length).toBe(5)
    await m.unmount()
  })

  it('Esc closes', async () => {
    const onClose = vi.fn()
    const m = await mount({ onClose })
    await pressKey(dialog(), 'Escape')
    expect(onClose).toHaveBeenCalled()
    await m.unmount()
  })

  it('traps Tab inside the panel', async () => {
    const m = await mount()
    const focusables = [...dialog().querySelectorAll('button:not([disabled]), a[href]')]
    const last = focusables[focusables.length - 1]
    act(() => last.focus())
    await pressKey(last, 'Tab')
    expect(dialog().contains(document.activeElement)).toBe(true)
    await m.unmount()
  })

  it('Mark all read calls the personal action', async () => {
    const a = actions()
    const m = await mount({ actions: a })
    await click(buttonsNamed(dialog(), /Mark all read/)[0])
    expect(a.markAllRead).toHaveBeenCalled()
    await m.unmount()
  })

  it('opening a row shows the detail, and Back returns focus to that row', async () => {
    const m = await mount()
    const rowBtn = dialog().querySelector('li[data-alert-id="w1"] [data-alert-open]')
    act(() => rowBtn.focus())
    await click(rowBtn)
    expect(dialog().textContent).toContain('What to do')
    const back = buttonsNamed(dialog(), /Back to the list/)[0]
    await click(back)
    const again = dialog().querySelector('li[data-alert-id="w1"] [data-alert-open]')
    expect(document.activeElement).toBe(again)
    await m.unmount()
  })

  it('hides links to pages the shared gates do not offer (no dead links)', async () => {
    const m = await mount({ links: { alertsPage: false, howOften: false } })
    const hrefs = [...dialog().querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(hrefs.some((h) => h?.startsWith('/alerts'))).toBe(false)
    await m.unmount()
    const m2 = await mount()
    const hrefs2 = [...dialog().querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(hrefs2).toContain('/alerts')
    expect(hrefs2).toContain('/alerts?tab=how-often')
    await m2.unmount()
  })
})
