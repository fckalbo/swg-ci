/**
 * Wrong-appliance licence (sidecar: code INVALID, message "Licence is for appliance … this appliance is …").
 * Not the same as "Licence is not bound to an appliance".
 * @param {unknown} err
 */
export function isLicenseBoundToOtherAppliance(err) {
  const detail = err?.response?.data?.detail
  const code =
    typeof detail === 'object' && detail !== null ? String(detail.code || '').toUpperCase() : ''
  const message =
    typeof detail === 'object' && detail !== null
      ? String(detail.message || '')
      : typeof detail === 'string'
        ? detail
        : String(err?.message || '')
  const blob = `${message}`.toLowerCase()
  if (blob.includes('not bound to an appliance')) return false
  if (code === 'INVALID' && /licence is for appliance/i.test(message) && /this appliance is/i.test(message)) {
    return true
  }
  if (blob.includes('wrong_appliance') || blob.includes('other_appliance')) return true
  return false
}

/**
 * @param {unknown} err
 */
export function licenseActivationErrorKind(err) {
  if (isLicenseBoundToOtherAppliance(err)) return 'wrong_appliance'
  const detail = err?.response?.data?.detail
  const text = JSON.stringify(detail ?? err?.message ?? '').toLowerCase()
  if (text.includes('signature') || text.includes('verify')) return 'signature'
  return 'generic'
}
