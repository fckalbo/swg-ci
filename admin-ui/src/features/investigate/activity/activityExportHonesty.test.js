import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'ActivityPage.jsx'), 'utf8')

describe('Activity export honesty (W4-HONEST-UI §7.6)', () => {
  it('hides the export button while history is down', () => {
    expect(src).toMatch(/historyBlocked/)
    expect(src).toMatch(/!historyBlocked \? \(/)
    expect(src).toMatch(/activity\.export/)
    // Export control is gated on historyBlocked (not shown when history is down).
    const gated = src.indexOf('!historyBlocked')
    const exportKey = src.indexOf("t('activity.export')")
    expect(gated).toBeGreaterThan(-1)
    expect(exportKey).toBeGreaterThan(gated)
    // Scope: the only export control sits in the PageHead actions block, and that block is
    // `!historyBlocked ? (...) : null` from its first token to its last.
    expect(src.split("t('activity.export')")).toHaveLength(2)
    const actionsAt = src.indexOf('actions={')
    const actionsEnd = src.indexOf('\n      />', actionsAt)
    expect(actionsAt).toBeGreaterThan(-1)
    expect(actionsEnd).toBeGreaterThan(actionsAt)
    const actions = src.slice(actionsAt, actionsEnd)
    expect(actions).toMatch(/^actions=\{\s*!historyBlocked \? \(/)
    expect(actions).toMatch(/\) : null\s*\}$/)
    expect(actions).toContain("t('activity.export')")
  })
})
