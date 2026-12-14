import { describe, expect, it } from 'vitest'
import { isLicenseBoundToOtherAppliance, licenseActivationErrorKind } from './licenseBound.js'

describe('licenseBound', () => {
  it('detects sidecar INVALID appliance mismatch message', () => {
    const err = {
      response: {
        data: {
          detail: {
            code: 'INVALID',
            message: 'Licence is for appliance X; this appliance is Y',
          },
        },
      },
    }
    expect(isLicenseBoundToOtherAppliance(err)).toBe(true)
    expect(licenseActivationErrorKind(err)).toBe('wrong_appliance')
  })

  it('does not treat unbound licence as wrong appliance', () => {
    const err = { response: { data: { detail: 'Licence is not bound to an appliance' } } }
    expect(isLicenseBoundToOtherAppliance(err)).toBe(false)
  })

  it('distinguishes signature errors', () => {
    const err = { response: { data: { detail: 'invalid signature' } } }
    expect(isLicenseBoundToOtherAppliance(err)).toBe(false)
    expect(licenseActivationErrorKind(err)).toBe('signature')
  })
})
