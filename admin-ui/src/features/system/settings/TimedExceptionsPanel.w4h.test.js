/**
 * W4-H r2: timed-exception UI offers "everyone" and surfaces the person/group refusal.
 * Source contract (no jsdom): panel must not offer user/group widening paths.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'TimedExceptionsPanel.jsx'), 'utf8')

const REFUSAL =
  "This appliance cannot yet limit an exception to one person at the gateway; choose 'everyone' or use a group rule"

describe('TimedExceptionsPanel W4-H scope honesty', () => {
  it('offers everyone as the only grant scope', () => {
    expect(src).toMatch(/scopeKind.*everyone|value="everyone"/)
    expect(src).toMatch(/settingsTimedExceptions\.scopeEveryone|'everyone'/)
    // Must not present a person/group selector that would widen silently.
    expect(src).not.toMatch(/option value="user"/)
    expect(src).not.toMatch(/option value="group"/)
  })

  it('shows the person/group refusal label from API or the CTO message', () => {
    expect(src).toMatch(/person_group_refusal|personGroupRefusal/)
    expect(src).toContain(REFUSAL)
  })
})
