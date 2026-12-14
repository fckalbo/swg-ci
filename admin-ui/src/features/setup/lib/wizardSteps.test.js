import { describe, expect, it } from 'vitest'
import { nextScreen, previousScreen, railStepForScreen } from './wizardSteps.js'

describe('wizardSteps', () => {
  it('skips network when host is not manageable', () => {
    expect(nextScreen('license', { hostManageable: false })).toBe('people')
    expect(previousScreen('people', { hostManageable: false })).toBe('license')
  })

  it('maps trial screen to network rail', () => {
    expect(railStepForScreen('networkTrial')).toBe('network')
    expect(railStepForScreen('licenseOther')).toBe('license')
  })

  it('skips licence on free packs and Windows PC without a bundle (P-r)', () => {
    expect(nextScreen('welcome', { needsLicence: false, hostManageable: true })).toBe('network')
    expect(nextScreen('people', { hasWindowsBundle: false })).toBe('verify')
    expect(previousScreen('verify', { hasWindowsBundle: false })).toBe('people')
    expect(previousScreen('network', { needsLicence: false })).toBe('welcome')
  })
})
