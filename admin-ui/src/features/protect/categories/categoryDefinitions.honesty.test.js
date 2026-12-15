import { describe, expect, it } from 'vitest'
import { CATEGORY_DEFINITIONS } from './categoryDefinitions.js'

describe('categoryDefinitions honesty (W4-HONEST-UI A22)', () => {
  it('does not hard-code adult_content (sidecar only accepts gambling/social_media/phishing)', () => {
    expect(CATEGORY_DEFINITIONS.some((c) => c.id === 'adult_content')).toBe(false)
    expect(CATEGORY_DEFINITIONS.map((c) => c.id).sort()).toEqual(['gambling', 'phishing', 'social_media'])
  })
})
