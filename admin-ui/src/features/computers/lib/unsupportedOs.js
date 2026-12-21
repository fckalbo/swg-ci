/**
 * W7-LINUX R2 / L7: what the PC's agent did not do, and why, from the ack's refused list (kept as
 * telemetry.refused on the endpoint row: sidecar/app/pilot/desired_state.py, GET /admin/endpoints
 * returns it as is). The agent never claims what it did not do:
 *   "<area>:unsupported_<reason>"  this system cannot do it (yet): unsupported_os, unsupported_wayland,
 *                                  unsupported_no_nftables, unsupported_tray_no_host, ...
 *   "<area>:error_<reason>"        it should work here and does not: error_cups_unreachable, ...
 * Other refusals (software:chrome:unsigned, ...) are not about the system and are not listed here.
 */

const UNSUPPORTED_RE = /^[a-z][a-z0-9_]*:unsupported_[a-z0-9_]+$/
const ERROR_RE = /^[a-z][a-z0-9_]*:error_[a-z0-9_]+$/

/** @param {Record<string, any> | null | undefined} row @param {RegExp} re */
function pick(row, re) {
  const refused = row?.telemetry?.refused
  if (!Array.isArray(refused)) return []
  const codes = refused.filter((code) => typeof code === 'string' && re.test(code))
  return [...new Set(codes)].sort()
}

/**
 * @param {Record<string, any> | null | undefined} row
 * @returns {string[]} the "<area>:unsupported_<reason>" codes, once each, sorted
 */
export function unsupportedOsCodes(row) {
  return pick(row, UNSUPPORTED_RE)
}

/**
 * @param {Record<string, any> | null | undefined} row
 * @returns {string[]} the "<area>:error_<reason>" codes, once each, sorted
 */
export function channelErrorCodes(row) {
  return pick(row, ERROR_RE)
}

// Reasons whose tail is a number the agent fills in (an IPP status, an HTTP status).
const REASON_PREFIXES = ['error_ipp_0x', 'error_cups_http_']

/**
 * The code in plain words, "<area>: <reason>", from detail.refused.area.* and
 * detail.refused.reason.* (en, fr, ar by hand; other languages fall back to English). A reason this
 * console does not know yet still reads honestly ("not supported here" / "not working").
 * @param {string} code
 * @param {(key: string, opts?: Record<string, unknown>) => string} t the 'computers' namespace
 * @returns {string}
 */
export function refusalText(code, t) {
  const [area, reason = ''] = String(code).split(':', 2)
  const areaText = t(`detail.refused.area.${area}`, { defaultValue: '' }) || t('detail.refused.area.other')
  let reasonText = t(`detail.refused.reason.${reason}`, { defaultValue: '' })
  if (!reasonText) {
    const prefix = REASON_PREFIXES.find((p) => reason.startsWith(p))
    if (prefix) reasonText = t(`detail.refused.reason.${prefix.replace(/_$/, '')}`, { defaultValue: '' })
  }
  if (!reasonText) {
    reasonText = t(reason.startsWith('error_') ? 'detail.refused.reason.errorOther' : 'detail.refused.reason.unsupportedOther')
  }
  return t('detail.refused.line', { area: areaText, reason: reasonText })
}
