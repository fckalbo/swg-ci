import { describe, expect, it } from 'vitest'
import { gateStepsFromCanary, plainVerdictLabel } from './gateSteps.js'

const t = (key) => key

describe('gateStepsFromCanary', () => {
  it('marks blocklist short-circuit on lists arch', () => {
    const steps = gateStepsFromCanary({ verdict: 'block', reason: 'blocklist' }, t)
    expect(steps[0].variant).toBe('decided-block')
    expect(steps[3].variant).toBe('verdict-block')
  })

  it('marks fail-open when triton times out', () => {
    const steps = gateStepsFromCanary({ verdict: 'allow', triton_timeout: true, reason: 'triton_timeout' }, t)
    expect(steps[2].variant).toBe('timeout')
    expect(steps[3].variant).toBe('verdict-allow')
  })
})

describe('plainVerdictLabel', () => {
  it('maps RBI to open safely', () => {
    expect(plainVerdictLabel('rbi', t)).toBe('verdict.openSafely')
  })

  it('maps would_be_checked_by_ai without claiming allow', () => {
    expect(plainVerdictLabel('would_be_checked_by_ai', t)).toBe('testSite.decidedBy.would_be_checked_by_ai')
    expect(plainVerdictLabel('would_be_checked_by_ai', t)).not.toBe('verdict.allow')
  })
})

describe('gateStepsFromCanary AI-on undecided', () => {
  it('does not paint Allow for would_be_checked_by_ai', () => {
    const steps = gateStepsFromCanary(
      { verdict: 'would_be_checked_by_ai', decided_by: 'would_be_checked_by_ai', reason: 'would_be_checked_by_ai' },
      t,
    )
    expect(steps[3].variant).not.toBe('verdict-allow')
    expect(steps[2].variant).not.toBe('decided-allow')
  })
})
