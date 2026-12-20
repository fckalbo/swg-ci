/** Live sidecar path (OpenAPI). Admin session cookie / Bearer — not classify JWT. */
export const AUDIT_VERIFY_PATH = '/admin/audit/verify'
/** Pre-CR-100 UI path — not in live OpenAPI. */
export const AUDIT_VERIFY_LEGACY_PATH = '/api/admin/audit/verify'

/**
 * Build the Audit Verify-chain request.
 * @param {{ isAuthenticated?: boolean }} [args]
 */
export function buildAuditVerifyRequest({ isAuthenticated = true } = {}) {
  if (!isAuthenticated) {
    return { ok: false, error: 'auth' }
  }
  return {
    ok: true,
    method: 'GET',
    path: AUDIT_VERIFY_PATH,
  }
}

/**
 * Map axios/network failures to the verify banner shape.
 * @param {unknown} err
 */
export function mapAuditVerifyFailure(err) {
  const status = err && typeof err === 'object' && 'response' in err ? err.response?.status : undefined
  const message =
    (err && typeof err === 'object' && 'message' in err && typeof err.message === 'string' && err.message) ||
    'verify failed'
  if (status === 401) {
    return { ok: false, error: 'auth', issues: [{ message: 'Missing or invalid admin session' }] }
  }
  if (status === 404) {
    return { ok: false, error: 'not_found', issues: [{ message }] }
  }
  return { ok: false, issues: [{ message }] }
}

/**
 * Trail status from verify JSON: top-level ``status``, else the ``_status`` issue, else from ``ok``.
 * @param {Record<string, unknown>} data
 */
function auditVerifyStatus(data) {
  const issues = Array.isArray(data.issues) ? data.issues : []
  const statusFromIssues = issues.find((i) => i && typeof i === 'object' && i.reason === '_status')
  return String(data.status || statusFromIssues?.status || (data.ok ? 'intact' : 'tampered'))
}

/**
 * W6-R (ruling L3141): only an intact or empty trail is OK. Unsigned, key_missing and every other status
 * are not, even when an older sidecar answered ok: true. Admin Changes, Audit evidence and the
 * auditor.evidence tile all use this one rule.
 * @param {Record<string, unknown> | null | undefined} data
 */
export function auditVerifyOk(data) {
  if (!data || typeof data !== 'object') return false
  const status = auditVerifyStatus(data)
  return data.ok === true && (status === 'intact' || status === 'empty')
}

/**
 * Normalise S2 verify JSON for the Admin changes "Check the trail" card (F-098).
 * Accepts top-level fields when present; also reads ``status`` from issues ``_status``.
 * @param {Record<string, unknown> | null | undefined} data
 */
export function summariseAuditVerify(data) {
  if (!data || typeof data !== 'object') {
    return { ok: false, status: 'unknown', checkpointAt: null, unsignedBeforeSeq: null, entryCount: null }
  }
  const status = auditVerifyStatus(data)
  const lastCp = data.last_checkpoint && typeof data.last_checkpoint === 'object' ? data.last_checkpoint : null
  const checkpointAt =
    data.checked_at ||
    lastCp?.at ||
    lastCp?.created_at ||
    lastCp?.timestamp ||
    null
  const unsignedBefore =
    data.unsigned_before_seq ??
    data.unsigned_before ??
    null
  return {
    ok: auditVerifyOk(data),
    status,
    checkpointAt: checkpointAt ? String(checkpointAt) : null,
    unsignedBeforeSeq: unsignedBefore == null || unsignedBefore === '' ? null : Number(unsignedBefore),
    entryCount: data.entry_count ?? data.entries_checked ?? null,
  }
}
