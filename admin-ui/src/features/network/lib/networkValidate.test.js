import { describe, expect, it } from 'vitest'
import { computeSubnetMaskFromPrefix } from './networkValidate.js'

describe('computeSubnetMaskFromPrefix', () => {
  it('maps /24 to class C mask', () => {
    expect(computeSubnetMaskFromPrefix(24)).toBe('255.255.255.0')
    expect(computeSubnetMaskFromPrefix('24')).toBe('255.255.255.0')
  })

  it('maps /8 and /32', () => {
    expect(computeSubnetMaskFromPrefix(8)).toBe('255.0.0.0')
    expect(computeSubnetMaskFromPrefix(32)).toBe('255.255.255.255')
  })

  it('returns empty for invalid input', () => {
    expect(computeSubnetMaskFromPrefix(0)).toBe('')
    expect(computeSubnetMaskFromPrefix(33)).toBe('')
    expect(computeSubnetMaskFromPrefix('')).toBe('')
  })
})
