import { describe, expect, it } from 'vitest'
import { adminUserState } from './adminUserState.js'

describe('adminUserState', () => {
  it('reads locked/active from disabled and leaves unknown fields null when absent', () => {
    const st = adminUserState({ username: 'a', disabled: true, roles: ['admin'] })
    expect(st.locked).toBe(true)
    expect(st.active).toBe(false)
    expect(st.mustChangePassword).toBe(null)
    expect(st.secondStepEnrolled).toBe(null)
    expect(st.enrollDeadline).toBe(null)
  })

  it('uses API fields when present without inventing secrets', () => {
    const st = adminUserState({
      disabled: false,
      must_change_password: true,
      second_step_enrolled: false,
      second_step_enrol_by: 1700000000,
    })
    expect(st.mustChangePassword).toBe(true)
    expect(st.secondStepEnrolled).toBe(false)
    expect(st.enrollDeadline).toBe(1700000000)
  })

  it('reads second_step_enrolled true without secrets', () => {
    const st = adminUserState({
      must_change_password: false,
      second_step_enrolled: true,
      second_step_enrol_by: null,
    })
    expect(st.mustChangePassword).toBe(false)
    expect(st.secondStepEnrolled).toBe(true)
    expect(st.enrollDeadline).toBe(null)
  })
})
