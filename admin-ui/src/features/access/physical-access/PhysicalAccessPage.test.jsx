/**
 * W4-HONEST-UI item 16: Physical access coming-soon page — no form, no write.
 */
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const DIR = dirname(fileURLToPath(import.meta.url))

describe('PhysicalAccessPage (W4-HONEST-UI item 16)', () => {
  it('ships a page with coming-soon copy and no input or write call', () => {
    const page = join(DIR, 'PhysicalAccessPage.jsx')
    expect(existsSync(page), 'PhysicalAccessPage.jsx must exist').toBe(true)
    const src = readFileSync(page, 'utf8')
    expect(src).toMatch(/Coming soon: decide who may enter which area/)
    expect(src).toMatch(/nothing on this page controls a door today/)
    expect(src).toMatch(/PHYSICAL_ACCESS_BODY_EN/)
    expect(src).not.toMatch(/<input|<textarea|<select|api\.(post|put|patch|delete)|fetch\(/i)
  })
})
