import { describe, expect, it } from 'vitest'
import { computersRedirectTarget } from './lib/redirects.js'

describe('computers legacy redirects', () => {
  it('covers endpoints routes from the rollout table', () => {
    expect(computersRedirectTarget('/endpoints')).toBe('/computers')
    expect(computersRedirectTarget('/endpoints/windows-agent')).toBe('/computers')
    expect(computersRedirectTarget('/endpoints/dev-1/software')).toBe('/computers/dev-1/software')
  })
})
