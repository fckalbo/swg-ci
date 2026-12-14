import { describe, expect, it } from 'vitest'
import { overrideRowsFromApi } from './overrideRows.js'

describe('overrideRowsFromApi', () => {
  it('flattens override map', () => {
    const rows = overrideRowsFromApi({ overrides: { 'a.test': 'allow', 'b.test': 'block' } })
    expect(rows).toEqual([
      { domain: 'a.test', verdict: 'allow' },
      { domain: 'b.test', verdict: 'block' },
    ])
  })
})
