import { describe, expect, it } from 'vitest'
import { isFailureToast } from './toastTone.js'

describe('isFailureToast', () => {
  it('detects failure keywords', () => {
    expect(isFailureToast('Delete request failed')).toBe(true)
    expect(isFailureToast('Export failed')).toBe(true)
    expect(isFailureToast('Access denied')).toBe(true)
  })

  it('treats success messages as non-failure', () => {
    expect(isFailureToast('Delete request submitted.')).toBe(false)
    expect(isFailureToast('Range marked as reviewed.')).toBe(false)
  })
})
