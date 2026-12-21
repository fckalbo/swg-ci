// @vitest-environment happy-dom
import { afterEach, describe, expect, it } from 'vitest'
import '@/i18n/index.js'
import { mountForTest } from '@/shared/lib/mountForTest.jsx'
import HealthStripItem from './HealthStripItem.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('HealthStripItem (spec §3.11, §10)', () => {
  it('"Check not set up" is grey, never green, and says so in words', async () => {
    const m = await mountForTest(
      <HealthStripItem status="not-set-up" label="Internet / upstream" plane="data" detail="Check not set up" href="/health" />,
    )
    const html = m.host.innerHTML
    expect(html).not.toMatch(/bg-allow|text-allow/)
    expect(m.host.textContent).toContain('Check not set up')
    expect(m.host.querySelector('[data-status]').getAttribute('data-status')).toBe('not-set-up')
    await m.unmount()
  })

  it('names one plane, never a merged network label', async () => {
    let m = await mountForTest(<HealthStripItem status="ok" label="Gateways" plane="data" detail="2 of 2 up" href="/health" />)
    expect(m.host.querySelector('[data-plane]').textContent).toBe('Data plane')
    await m.unmount()
    m = await mountForTest(<HealthStripItem status="ok" label="Console" plane="management" detail="Working" href="/health" />)
    expect(m.host.querySelector('[data-plane]').textContent).toBe('Management plane')
    await m.unmount()
    m = await mountForTest(<HealthStripItem status="ok" label="AI check" plane={null} detail="Answering" href="/health" />)
    expect(m.host.querySelector('[data-plane]')).toBeNull()
    expect(m.host.textContent).not.toMatch(/Network|Appliance IP|Both planes/)
    await m.unmount()
  })

  it('always pairs colour with a status word', async () => {
    const m = await mountForTest(<HealthStripItem status="critical" label="Gateways" plane="data" detail="0 of 2 up" href="/health" />)
    expect(m.host.textContent).toMatch(/Down/)
    await m.unmount()
  })
})
