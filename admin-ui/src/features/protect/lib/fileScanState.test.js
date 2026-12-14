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
