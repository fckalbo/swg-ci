import { describe, expect, it } from 'vitest'
import { describeRbiOverflow } from './rbiOverflow.js'

describe('describeRbiOverflow', () => {
  it('defaults to busy_page when API omits overflow_action', () => {
    expect(describeRbiOverflow({})).toMatchObject({ action: 'busy_page', isBusyPage: true, isDegrade: false })
  })

  it('honours API overflow_action when present', () => {
    expect(describeRbiOverflow({ overflow_action: 'degrade' }).isDegrade).toBe(true)
  })
})
