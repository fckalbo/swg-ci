import { describe, expect, it } from 'vitest'
import { dataLeaksRedirectTarget } from './redirects.js'

describe('dataLeaksRedirectTarget', () => {
  it('maps /compliance/dlp to /data-leaks', () => {
    expect(dataLeaksRedirectTarget('/compliance/dlp')).toBe('/data-leaks')
    expect(dataLeaksRedirectTarget('/compliance/dlp/', '?tab=policy')).toBe('/data-leaks?tab=rules')
    expect(dataLeaksRedirectTarget('/compliance/dlp', '?view=all&q=pci')).toBe('/data-leaks?filter=all&q=pci')
  })

  it('returns null for unrelated paths', () => {
    expect(dataLeaksRedirectTarget('/traffic')).toBeNull()
  })
})
