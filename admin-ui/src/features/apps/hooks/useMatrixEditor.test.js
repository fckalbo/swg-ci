import { describe, expect, it } from 'vitest'
import { cellEnforcedForSystem } from './matrixCellEnforced.js'

describe('matrix private_app watch-only', () => {
  it('private_app cells are watch-only when Pomerium half is not enforced', () => {
    expect(
      cellEnforcedForSystem(
        { kind: 'private_app', half: 'inside' },
        { casbEnforced: true, pomeriumEnforced: false },
      ),
    ).toBe(false)
  })

  it('casb cells follow CASB half', () => {
    expect(
      cellEnforcedForSystem(
        { kind: 'casb_app', half: 'outside' },
        { casbEnforced: true, pomeriumEnforced: false },
      ),
    ).toBe(true)
  })

  it('private_app enforced only when pomerium half is enforced', () => {
    expect(
      cellEnforcedForSystem(
        { kind: 'private_app', half: 'inside' },
        { casbEnforced: false, pomeriumEnforced: true },
      ),
    ).toBe(true)
  })
})
