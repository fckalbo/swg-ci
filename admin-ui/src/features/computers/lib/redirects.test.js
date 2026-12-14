import { describe, expect, it } from 'vitest'
import { computersRedirectTarget } from './redirects.js'

describe('computersRedirectTarget', () => {
  it('maps /endpoints to /computers', () => {
    expect(computersRedirectTarget('/endpoints')).toBe('/computers')
    expect(computersRedirectTarget('/endpoints', 'q=pc-01')).toBe('/computers?q=pc-01')
  })

  it('maps software and windows-agent paths', () => {
    expect(computersRedirectTarget('/endpoints/abc/software')).toBe('/computers/abc/software')
    expect(computersRedirectTarget('/endpoints/windows-agent')).toBe('/computers')
  })
})
