/**
 * Case drawer helpers for Data leaks (detect-and-alert honesty).
 */

/**
 * @param {Record<string, unknown> | null | undefined} row
 * @returns {{ evidenceLabelKey: string, evidenceConfigured: boolean }}
 */
export function caseEvidenceState(row) {
  const uri = row?.evidence_uri
  const status = String(row?.evidence_status || '').toLowerCase()
  if (uri || status === 'available' || row?.evidence_configured === true) {
    return { evidenceLabelKey: 'evidenceAvailable', evidenceConfigured: true }
  }
  return { evidenceLabelKey: 'evidenceNotConfigured', evidenceConfigured: false }
}

/**
 * @param {{ scan_path?: string, risk_action?: string } | null | undefined} row
 * @returns {{ noteKey: string } | null}
 */
export function caseTransferHonestyNote(row) {
  if (!row) return null
  const path = String(row.scan_path || '')
    .trim()
    .toLowerCase()
  if (path !== 'tap_stream') return null
  const risk = String(row.risk_action || '')
    .trim()
    .toLowerCase()
  if (risk === 'alert') return { noteKey: 'transferDetectAlert' }
  return { noteKey: 'transferDetectOnly' }
}

/**
 * @param {Record<string, unknown> | null | undefined} row
 * @returns {string}
 */
export function caseLinkedInvestigationId(row) {
  if (!row) return ''
  const explicit =
    row.investigation_case_id ||
    row.case_id ||
    row.investigation_case_number ||
    row.case_number
  if (explicit) return String(explicit)
  const c = row.case
  if (c && typeof c === 'object') {
    const nested = /** @type {Record<string, unknown>} */ (c).investigation_case_id
    if (nested) return String(nested)
  }
  return ''
}
