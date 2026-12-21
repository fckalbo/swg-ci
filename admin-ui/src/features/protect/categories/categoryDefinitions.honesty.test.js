import { describe, expect, it } from 'vitest'
import { CATEGORY_DEFINITIONS } from './categoryDefinitions.js'

describe('categoryDefinitions honesty (W4-HONEST-UI A22)', () => {
  it('does not hard-code adult_content (sidecar only accepts gambling/social_media/phishing)', () => {
    expect(CATEGORY_DEFINITIONS.some((c) => c.id === 'adult_content')).toBe(false)
    expect(CATEGORY_DEFINITIONS.map((c) => c.id).sort()).toEqual(['gambling', 'phishing', 'social_media'])
  })

  it('C-02: ships no made-up phishing domains (.example / .fake / .scam)', () => {
    const phishing = CATEGORY_DEFINITIONS.find((c) => c.id === 'phishing')
    expect(phishing.defaults).toEqual([])
    for (const c of CATEGORY_DEFINITIONS) {
      for (const d of c.defaults) expect(d).not.toMatch(/\.(example|fake|scam|test|invalid)$/)
    }
  })
})
