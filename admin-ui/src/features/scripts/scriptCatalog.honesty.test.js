import { describe, expect, it } from 'vitest'
import { SCRIPT_CATALOG } from './scriptCatalog.js'

describe('scriptCatalog honesty (W4-HONEST-UI V-04)', () => {
  it('does not list generate_jwt in the customer catalog by default', () => {
    expect(SCRIPT_CATALOG.some((e) => e.name === 'generate_jwt')).toBe(false)
  })
})
