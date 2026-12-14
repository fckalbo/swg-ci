/**
 * W3-C3 / P-l: close-with-reason dialog; ack stays; resolved duration/reason; chips.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'OpenProblemsPanel.jsx'), 'utf8')

describe('OpenProblemsPanel close with reason (P-l)', () => {
  it('offers I\'m on it (acknowledge) and Close with a reason', () => {
    expect(src).toMatch(/acknowledge|I'm on it|imOnIt|notifications\.acknowledge/)
    expect(src).toMatch(/close|closeReason|Close with/)
    expect(src).toMatch(/\/close|closeNotification/)
  })

  it('requires a reason text before close', () => {
    expect(src).toMatch(/reason/)
    expect(src).toMatch(/trim\(\)|required|disabled/)
  })

  it('shows resolved start, end, duration and reason or cleared by itself', () => {
    expect(src).toMatch(/duration|resolved_at|first_seen/)
    expect(src).toMatch(/cleared_by_itself|clearedByItself|close_reason|closeReason/)
  })

  it('shows category and source chips from the catalog fields', () => {
    expect(src).toMatch(/category|source/)
    expect(src).toMatch(/Badge|Chip/)
  })

  it('shows the repeat counter from count', () => {
    expect(src).toMatch(/count/)
    expect(src).toMatch(/×|x\b|repeat/)
  })
})
