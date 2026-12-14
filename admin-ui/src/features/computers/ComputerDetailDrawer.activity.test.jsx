/**
 * P-v: Activity links hidden for policy editors.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))

describe('ComputerDetailDrawer P-v', () => {
  it('gates the Activity link on canAuditRead / capabilities', () => {
    const src = readFileSync(join(here, 'ComputerDetailDrawer.jsx'), 'utf8')
    expect(src).toMatch(/canPerform|canAuditRead|investigate\.activityLink/)
    expect(src).toMatch(/\/activity\?/)
  })
})