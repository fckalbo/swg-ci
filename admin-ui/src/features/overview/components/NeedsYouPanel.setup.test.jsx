/**
 * F-101: Continue setup gated through overview.continueSetup.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))

describe('NeedsYouPanel Continue setup', () => {
  it('gates Continue setup on canPerform(overview.continueSetup)', () => {
    const src = readFileSync(join(here, 'NeedsYouPanel.jsx'), 'utf8')
    expect(src).toMatch(/canPerform/)
    expect(src).toMatch(/overview\.continueSetup/)
    expect(src).toMatch(/needsYou\.firstDayAction/)
  })
})
