/**
 * W4-H: header LocaleSwitcher must badge coverage-partial locales.
 * Source contract (no jsdom): the switcher imports coverage and badge copy.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'LocaleSwitcher.jsx'), 'utf8')

describe('LocaleSwitcher W4-H partial badges', () => {
  it('computes partial from localeCoverage (not hard-coded list alone)', () => {
    expect(src).toMatch(/localeCoverage|isLocalePartial/)
    expect(src).toMatch(/preferencesLanguagePartialBadge|languagePartialBadge/)
  })
})
