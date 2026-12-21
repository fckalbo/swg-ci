import { describe, expect, it } from 'vitest'
import {
  deriveFileScanUi,
  fileOverScanUploadLimit,
  mapTestScanVerdict,
  normaliseScanFailMode,
  FILE_SCAN_UPLOAD_MAX_BYTES,
} from './fileScanState.js'

describe('fileScanState', () => {
  it('deriveFileScanUi marks scanner down when enabled but clamav is off', () => {
    expect(deriveFileScanUi({ ff_file_scan_enabled: true, clamav_up: false }).chip).toBe('down')
  })

  it('deriveFileScanUi marks off when feature flag is false', () => {
    expect(deriveFileScanUi({ ff_file_scan_enabled: false, clamav_up: true }).chip).toBe('off')
  })

  it('deriveFileScanUi never says ready while the install flag is off (BE-03)', () => {
    const ui = deriveFileScanUi({ ff_file_scan_enabled: true, clamav_up: true, install_flag_on: false })
    expect(ui.chip).toBe('off')
    expect(ui.installOff).toBe(true)
    expect(deriveFileScanUi({ ff_file_scan_enabled: true, clamav_up: true, install_flag_on: true }).chip).toBe('ready')
    expect(deriveFileScanUi({ ff_file_scan_enabled: true, clamav_up: true, install_flag_on: true }).installOff).toBe(false)
  })

  it('deriveFileScanUi reports HTTPS coverage from the status API (BE-03)', () => {
    expect(deriveFileScanUi({ https_downloads_scanned: false }).httpsCoverage).toBe('plainHttpOnly')
    expect(deriveFileScanUi({ https_downloads_scanned: true }).httpsCoverage).toBe('inspected')
    expect(deriveFileScanUi({}).httpsCoverage).toBe('unknown')
  })

  it('normaliseScanFailMode keeps block vs detect_only', () => {
    expect(normaliseScanFailMode('block')).toBe('block')
    expect(normaliseScanFailMode('detect_only')).toBe('detect_only')
    expect(normaliseScanFailMode(undefined)).toBe('detect_only')
  })

  it('mapTestScanVerdict surfaces fail-open skips', () => {
    expect(mapTestScanVerdict({ verdict: 'skipped', fail_open: true })).toBe('failOpen')
    expect(mapTestScanVerdict({ verdict: 'infected' })).toBe('block')
    expect(mapTestScanVerdict({ verdict: 'clean' })).toBe('allow')
  })

  it('fileOverScanUploadLimit uses 60 MiB nginx guard', () => {
    const big = new File([new Uint8Array(FILE_SCAN_UPLOAD_MAX_BYTES + 1)], 'big.bin')
    expect(fileOverScanUploadLimit(big)).toBe(true)
    const ok = new File([new Uint8Array(10)], 'ok.bin')
    expect(fileOverScanUploadLimit(ok)).toBe(false)
  })
})
