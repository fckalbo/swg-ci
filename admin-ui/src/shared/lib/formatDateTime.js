/**
 * Format an ISO timestamp as a locale date then time (not a raw dump).
 * @param {string | Date | null | undefined} value
 * @param {string} [locale]
 */
export function formatDateTime(value, locale) {
  if (value == null || value === '') return ''
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  return d.toLocaleString(locale || undefined, { dateStyle: 'medium', timeStyle: 'short' })
}
