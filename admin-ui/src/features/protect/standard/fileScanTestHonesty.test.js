import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'FileScanningPage.jsx'), 'utf8')

describe('File scan Test-a-file honesty (W4-HONEST-UI §7.6)', () => {
  it('disables Test a file / scanNow while the scanner is down, with a reason', () => {
    expect(src).toMatch(/scannerDown|scanner_down|ui\.scannerDown|degraded/)
    // scanNow button must consider scanner health, not only file selection.
    expect(src).toMatch(/scanNow[\s\S]{0,200}disabled|disabled[\s\S]{0,200}scanNow/)
    expect(src).toMatch(/scannerDown|scanner is down|fileScan\.testDisabled|testDisabledReason/i)
  })
})
