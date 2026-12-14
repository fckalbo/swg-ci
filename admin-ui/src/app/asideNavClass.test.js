import { describe, expect, it } from 'vitest'
import { asideNavClass } from './asideNavClass.js'

/**
 * F-089: Arabic (RTL) must keep the rail on screen. Closed mobile uses a directional
 * slide only below md; md+ never applies a translate that fights `rtl:`.
 */
describe('asideNavClass (F-089 RTL rail)', () => {
  it('does not leave an unconditional rtl:translate-x-full that beats md:translate-x-0', () => {
    const closed = asideNavClass(false)
    expect(closed).not.toMatch(/(?:^|\s)rtl:translate-x-full(?:\s|$)/)
    expect(closed).toMatch(/max-md:/)
  })

  it('opens without hiding the rail', () => {
    const open = asideNavClass(true)
    expect(open).toMatch(/translate-x-0/)
    expect(open).toMatch(/start-0/)
  })

  it('keeps the closed rail off-canvas only on small screens, with logical start edge', () => {
    const closed = asideNavClass(false)
    expect(closed).toMatch(/start-0/)
    expect(closed).toMatch(/max-md:ltr:-translate-x-full/)
    expect(closed).toMatch(/max-md:rtl:translate-x-full/)
  })
})
