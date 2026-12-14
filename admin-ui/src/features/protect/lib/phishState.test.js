import { describe, expect, it } from 'vitest'
import { mapPhishCheckVerdict, phishWarningsEnabled } from './phishState.js'

describe('phishState', () => {
  it('phishWarningsEnabled follows configured flag', () => {
    expect(phishWarningsEnabled({ configured: true })).toBe(true)
    expect(phishWarningsEnabled({ configured: false })).toBe(false)
  })

  it('mapPhishCheckVerdict maps warn vs miss', () => {
    expect(mapPhishCheckVerdict('warn')).toBe('warn')
    expect(mapPhishCheckVerdict('miss')).toBe('miss')
  })
})
