/**
 * C-01: the Email links test must never reach the setup-wizard canary (fixed "allow", F-105).
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const here = dirname(fileURLToPath(import.meta.url))

describe('EmailLinksPage C-01', () => {
  it('uses checkEmailLinks (POST /admin/classify/test), never the canary', () => {
    const src = readFileSync(join(here, 'EmailLinksPage.jsx'), 'utf8')
    expect(src).not.toMatch(/test-canary|TEST_URL_CANARY_PATH|testUrlCanary/)
    expect(src).toMatch(/checkEmailLinks/)
  })

  it('renders an answer without a verdict as an error, never a dash or "allow"', () => {
    const src = readFileSync(join(here, 'EmailLinksPage.jsx'), 'utf8')
    expect(src).not.toMatch(/row\.verdict \?\? '—'/)
    expect(src).toMatch(/testNoVerdict/)
  })
})
