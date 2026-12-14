/** @typedef {'ready' | 'down' | 'off'} FileScanChip */

/**
 * @param {{ ff_file_scan_enabled?: boolean, clamav_up?: boolean } | null | undefined} status
 * @returns {{ chip: FileScanChip, scannerAnswering: boolean, scanningOn: boolean }}
 */
export function deriveFileScanUi(status) {
  const scanningOn = Boolean(status?.ff_file_scan_enabled)
  const scannerAnswering = Boolean(status?.clamav_up)
  if (!scanningOn) return { chip: 'off', scannerAnswering, scanningOn }
  if (!scannerAnswering) return { chip: 'down', scannerAnswering, scanningOn }
  return { chip: 'ready', scannerAnswering, scanningOn }
}

/**
 * Normalise scan_fail_mode from the API.
 * @param {string | undefined | null} mode
 */
export function normaliseScanFailMode(mode) {
  return mode === 'block' ? 'block' : 'detect_only'
}

/**
 * Plain verdict for operator test uploads.
 * @param {{ verdict?: string, fail_open?: boolean, signature?: string, sha256?: string }} row
 */
export function mapTestScanVerdict(row) {
  const verdict = String(row?.verdict || '').toLowerCase()
  if (verdict === 'block' || verdict === 'infected') return 'block'
  if (row?.fail_open || verdict === 'skipped') return 'failOpen'
  if (verdict === 'allow' || verdict === 'clean' || verdict === 'ok') return 'allow'
  return 'unknown'
}

/** Client-side guard aligned with nginx body limit on /api/ (bytes). */
export const FILE_SCAN_UPLOAD_MAX_BYTES = 60 * 1024 * 1024

/**
 * @param {File | null | undefined} file
 */
export function fileOverScanUploadLimit(file) {
  if (!file) return false
  return file.size > FILE_SCAN_UPLOAD_MAX_BYTES
}
