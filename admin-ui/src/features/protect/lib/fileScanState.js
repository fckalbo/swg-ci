/** @typedef {'ready' | 'down' | 'off'} FileScanChip */
/** @typedef {'inspected' | 'plainHttpOnly' | 'unknown'} FileScanHttpsCoverage */

/**
 * BE-03: "ready" only when downloads are really checked. ``install_flag_on === false`` means the
 * proxy's download check is off at install (FF_FILE_SCAN_ENABLED): the admin switch alone does
 * nothing, so the chip says off. ``https_downloads_scanned`` comes from the sidecar's HTTPS
 * inspection setting; without inspection only plain-HTTP downloads are scanned.
 * @param {{ ff_file_scan_enabled?: boolean, clamav_up?: boolean, install_flag_on?: boolean, https_downloads_scanned?: boolean } | null | undefined} status
 * @returns {{ chip: FileScanChip, scannerAnswering: boolean, scanningOn: boolean, installOff: boolean, httpsCoverage: FileScanHttpsCoverage }}
 */
export function deriveFileScanUi(status) {
  const installOff = status?.install_flag_on === false
  const scanningOn = Boolean(status?.ff_file_scan_enabled) && !installOff
  const scannerAnswering = Boolean(status?.clamav_up)
  const https = status?.https_downloads_scanned
  const httpsCoverage = https === true ? 'inspected' : https === false ? 'plainHttpOnly' : 'unknown'
  const base = { scannerAnswering, scanningOn, installOff, httpsCoverage }
  if (!scanningOn) return { chip: 'off', ...base }
  if (!scannerAnswering) return { chip: 'down', ...base }
  return { chip: 'ready', ...base }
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
