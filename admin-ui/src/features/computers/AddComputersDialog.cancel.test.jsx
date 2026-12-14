/**
 * P-d: enrolment panel offers Cancel this code (DELETE enrollment-codes).
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))

describe('AddComputersDialog P-d', () => {
  it('offers Cancel this code and calls the delete enrolment route', () => {
    const src = readFileSync(join(here, 'AddComputersDialog.jsx'), 'utf8')
    expect(src).toMatch(/Cancel this code/)
    expect(src).toMatch(/enrollment-codes/)
    expect(src).toMatch(/\.delete\(/)
  })
})
