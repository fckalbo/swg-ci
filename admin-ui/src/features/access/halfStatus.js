/** Map compile half_status enums to HonestyBadge tone + operator-facing label keys. */

export function halfTone(status) {
  if (status === 'enforced') return 'ok'
  if (status === 'metadata_only') return 'warn'
  return 'warn'
}

/**
 * @param {string | undefined | null} status
 * @param {(key: string) => string} t  i18n t bound to access.half.*
 */
export function halfLabel(status, t) {
  const s = String(status || 'configured_off')
  if (s === 'enforced') return t('enforced')
  if (s === 'metadata_only') return t('metadataOnly')
  if (s === 'configured_off' || s === 'off') return t('off')
  return t('unknown', { status: s })
}
