import { describe, expect, it } from 'vitest'
import { grantChipTone, grantEffectKey } from './grantLabels.js'

describe('grantEffectKey', () => {
  it('uses recorded labels when outside half is not enforced', () => {
    expect(grantEffectKey('allow', true)).toBe('allow')
    expect(grantEffectKey('allow', false)).toBe('allowRecorded')
    expect(grantEffectKey('block', true)).toBe('block')
    expect(grantEffectKey('block', false)).toBe('blockRecorded')
    expect(grantEffectKey('none', true)).toBe('none')
  })
})

describe('grantChipTone', () => {
  it('uses neutral chips until enforcement is on', () => {
    expect(grantChipTone('allow', false)).toBe('neutral')
    expect(grantChipTone('block', false)).toBe('neutral')
    expect(grantChipTone('allow', true)).toBe('allow')
    expect(grantChipTone('block', true)).toBe('block')
  })
})
