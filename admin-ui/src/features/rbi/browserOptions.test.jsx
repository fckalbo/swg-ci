/** @vitest-environment happy-dom */
import { describe, expect, it } from 'vitest'
import { browserOptionsFromImages } from './browserOptions.js'

describe('P-t browser choice lists only catalog images', () => {
  it('returns only catalog images with no Chrome/Brave fallback', () => {
    const opts = browserOptionsFromImages([
      { image_id: 'firefox', friendly_name: 'Firefox', name: 'firefox' },
    ])
    expect(opts.map((o) => o.value)).toEqual(['firefox'])
    expect(opts.some((o) => /chrome|brave/i.test(o.label))).toBe(false)
  })

  it('returns an empty list when the catalog has no images (no hardcoded fallback)', () => {
    expect(browserOptionsFromImages([])).toEqual([])
    expect(browserOptionsFromImages(null)).toEqual([])
  })
})
