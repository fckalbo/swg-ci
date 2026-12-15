import { describe, expect, it } from 'vitest'
import { describeRbiOverflow } from './rbiOverflow.js'

describe('describeRbiOverflow (W4-HONEST-UI A13)', () => {
  it('returns unknown when API omits overflow_action (never defaults to busy_page)', () => {
    expect(describeRbiOverflow({})).toMatchObject({ action: 'unknown', isBusyPage: false, isDegrade: false })
    expect(describeRbiOverflow(null).action).toBe('unknown')
  })

  it('honours API overflow_action when present', () => {
    expect(describeRbiOverflow({ overflow_action: 'degrade' }).isDegrade).toBe(true)
    expect(describeRbiOverflow({ overflow_action: 'busy_page' }).isBusyPage).toBe(true)
  })
})
