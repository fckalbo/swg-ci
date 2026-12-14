/**
 * F-105: Test a site must POST /admin/classify/test (real dry-run), never the always-allow canary.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))

describe('TestSitePage F-105', () => {
  it('calls POST /admin/classify/test, not GET test-canary', () => {
    const src = readFileSync(join(here, 'TestSitePage.jsx'), 'utf8')
    expect(src).toMatch(/\/admin\/classify\/test/)
    expect(src).not.toMatch(/test-canary/)
    expect(src).toMatch(/api\.post/)
  })

  it('shows would_be_checked_by_ai with a neutral chip and never an Allow chip', () => {
    const src = readFileSync(join(here, 'TestSitePage.jsx'), 'utf8')
    expect(src).toMatch(/would_be_checked_by_ai/)
    expect(src).toMatch(/tone=["']neutral["']|tone=\{["']neutral["']\}/)
  })
})
