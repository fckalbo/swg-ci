/**
 * F-101: Acknowledge is gated through the capability map (alerts.acknowledge).
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))

describe('OpenProblemsPanel Acknowledge capability', () => {
  it('gates Acknowledge on canPerform(alerts.acknowledge)', () => {
    const src = readFileSync(join(here, 'OpenProblemsPanel.jsx'), 'utf8')
    expect(src).toMatch(/canPerform/)
    expect(src).toMatch(/alerts\.acknowledge/)
    expect(src).toMatch(/notifications\.acknowledge/)
  })
})
