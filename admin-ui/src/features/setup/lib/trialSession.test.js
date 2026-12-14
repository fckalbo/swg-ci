// @vitest-environment happy-dom
import { afterEach, describe, expect, it } from 'vitest'
import {
  clearWizardTrialPending,
  isWizardTrialPending,
  markWizardTrialPending,
} from './trialSession.js'

describe('trialSession', () => {
  afterEach(() => {
    clearWizardTrialPending()
  })

  it('tracks wizard-started trials until confirm clears', () => {
    expect(isWizardTrialPending()).toBe(false)
    markWizardTrialPending()
    expect(isWizardTrialPending()).toBe(true)
    clearWizardTrialPending()
    expect(isWizardTrialPending()).toBe(false)
  })
})
