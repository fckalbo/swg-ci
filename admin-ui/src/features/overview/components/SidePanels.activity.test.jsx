/**
 * C-2 / P-v: SidePanels Activity link gated through investigate.activityLink.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))

describe('SidePanels Activity link', () => {
  it('gates /activity through canPerform(investigate.activityLink)', () => {
    const src = readFileSync(join(here, 'SidePanels.jsx'), 'utf8')
    expect(src).toMatch(/canPerform/)
    expect(src).toMatch(/investigate\.activityLink/)
    expect(src).toMatch(/to="\/activity"/)
  })
})
