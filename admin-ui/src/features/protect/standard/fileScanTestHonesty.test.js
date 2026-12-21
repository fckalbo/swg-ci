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

describe('File scanning install-off and HTTPS coverage copy (BE-03)', () => {
  const here = dirname(fileURLToPath(import.meta.url))
  const locale = (l) =>
    JSON.parse(readFileSync(join(here, '../../../i18n/locales', l, 'protect.json'), 'utf8')).fileScan

  it.each(['en-US', 'fr-FR', 'ar-SA'])('%s has the install-off and plain-HTTP-only strings', (l) => {
    const fs = locale(l)
    for (const k of ['installOffTitle', 'installOffBody', 'plainHttpOnlyTitle', 'plainHttpOnlyBody', 'httpsUnknownBody', 'modeLockedInstallOff']) {
      expect(typeof fs[k], `${l} fileScan.${k}`).toBe('string')
      expect(fs[k].trim().length, `${l} fileScan.${k}`).toBeGreaterThan(0)
    }
    // How to turn it on names the exact install setting (same in every language).
    expect(fs.installOffBody).toContain('FF_FILE_SCAN_ENABLED=1')
    expect(fs.modeLockedInstallOff).toContain('FF_FILE_SCAN_ENABLED=1')
    expect(fs.plainHttpOnlyBody).toMatch(/HTTP/)
    expect(fs.plainHttpOnlyBody).toMatch(/HTTPS/)
  })
})
