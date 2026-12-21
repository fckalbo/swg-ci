// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { buttonsNamed, click, mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'
import AlertDetail from './AlertDetail.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

const item = {
  id: 'c1',
  title: 'Internet line unreachable',
  summary: 'The appliance cannot reach outside sites.',
  what_to_do: 'Check the router and the internet line.',
  severity: 'critical',
  state: 'open',
  category: 'system',
  source: 'alertmanager',
  link: '/health',
  first_seen: '2026-12-21T14:02:00Z',
  last_seen: '2026-12-21T14:05:00Z',
  count: 1,
  read: false,
}

const actions = () => ({
  ack: vi.fn(async () => {}),
  close: vi.fn(async () => {}),
  snooze: vi.fn(async () => {}),
  markRead: vi.fn(async () => {}),
  markUnread: vi.fn(async () => {}),
})

async function mount(props = {}) {
  return mountForTest(
    <AlertDetail
      item={item}
      canAct
      readOnly={false}
      position={{ index: 1, total: 7 }}
      onPrev={() => {}}
      onNext={() => {}}
      onBack={() => {}}
      actions={props.actions ?? actions()}
      {...props}
    />,
  )
}

describe('AlertDetail (spec §3.7, §9)', () => {
  it('shows what happened, what to do and the server link to fix', async () => {
    const m = await mount()
    expect(m.host.textContent).toContain('What happened')
    expect(m.host.textContent).toContain('The appliance cannot reach outside sites.')
    expect(m.host.textContent).toContain('Check the router and the internet line.')
    const fix = [...m.host.querySelectorAll('a')].find((a) => a.getAttribute('href') === '/health')
    expect(fix).toBeTruthy()
    await m.unmount()
  })

  it('auditor (canAct=false) is view-only: no acknowledge, no close', async () => {
    const m = await mount({ canAct: false })
    expect(buttonsNamed(m.host, /I'm on it/).length).toBe(0)
    expect(buttonsNamed(m.host, /Close with reason/).length).toBe(0)
    expect(m.host.textContent).toMatch(/View only/)
    await m.unmount()
  })

  it('close needs a reason: the button stays disabled while blank', async () => {
    const a = actions()
    const m = await mount({ actions: a })
    const btn = buttonsNamed(m.host, /Close with reason/)[0]
    expect(btn.disabled).toBe(true)
    const box = m.host.querySelector('textarea')
    await typeInto(box, '   ')
    expect(buttonsNamed(m.host, /Close with reason/)[0].disabled).toBe(true)
    await typeInto(box, 'Line fixed by the provider')
    const ready = buttonsNamed(m.host, /Close with reason/)[0]
    expect(ready.disabled).toBe(false)
    await click(ready)
    await settle()
    expect(a.close).toHaveBeenCalledWith('c1', 'Line fixed by the provider')
    await m.unmount()
  })

  it('acknowledge calls ack', async () => {
    const a = actions()
    const m = await mount({ actions: a })
    await click(buttonsNamed(m.host, /I'm on it/)[0])
    expect(a.ack).toHaveBeenCalledWith('c1')
    await m.unmount()
  })

  it('shows snooze disabled with the reason for a System alert', async () => {
    const m = await mount()
    const snoozes = buttonsNamed(m.host, /Snooze for me/)
    expect(snoozes.length).toBeGreaterThan(0)
    for (const s of snoozes) expect(s.disabled).toBe(true)
    expect(m.host.textContent).toMatch(/cannot be snoozed/)
    await m.unmount()
  })

  it('has labelled previous / next buttons and the position', async () => {
    const onNext = vi.fn()
    const m = await mount({ onNext })
    expect(buttonsNamed(m.host, /^Previous alert$/).length).toBe(1)
    await click(buttonsNamed(m.host, /^Next alert$/)[0])
    expect(onNext).toHaveBeenCalled()
    expect(m.host.textContent).toContain('1 of 7')
    await m.unmount()
  })

  it('store-down pauses every action', async () => {
    const m = await mount({ readOnly: true })
    for (const b of buttonsNamed(m.host, /I'm on it|Close with reason|Snooze for me/)) expect(b.disabled).toBe(true)
    await m.unmount()
  })
})
