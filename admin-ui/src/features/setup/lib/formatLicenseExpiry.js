/**
 * @param {unknown} value epoch seconds or ISO string
 * @param {string} [locale]
 */
export function formatLicenseExpiry(value, locale) {
  if (value == null || value === '') return '—'
  let date
  if (typeof value === 'number' || /^\d+$/.test(String(value))) {
    const n = Number(value)
    const ms = n > 1e12 ? n : n * 1000
    date = new Date(ms)
  } else {
    date = new Date(String(value))
  }
  if (Number.isNaN(date.getTime())) return String(value)
  return new Intl.DateTimeFormat(locale || undefined, { dateStyle: 'medium' }).format(date)
}
