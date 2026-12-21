/**
 * Bidi isolation and locale numbers for the W8 console (spec §7).
 *
 * - `<Bdi ltr>` for IPs, URLs, codes, times and numbers with a unit (they never mirror in Arabic);
 *   `<Bdi>` (auto) for names.
 * - Numbers and times always use Latin digits (`numberingSystem: 'latn'`), also in Arabic, so they
 *   read the same as IPs and logs. A formatted percent is isolated so "93 %" never splits.
 */

/**
 * @param {{ ltr?: boolean, children?: import('react').ReactNode, className?: string }} props
 */
export function Bdi({ ltr = false, children, className }) {
  return (
    <bdi dir={ltr ? 'ltr' : undefined} className={className}>
      {children}
    </bdi>
  )
}

/** @param {string | undefined} locale */
function loc(locale) {
  return locale || 'en-US'
}

/**
 * @param {number | null | undefined} n
 * @param {string} [locale]
 * @param {Intl.NumberFormatOptions} [opts]
 */
export function formatNumber(n, locale, opts = {}) {
  if (n == null || !Number.isFinite(Number(n))) return ''
  return new Intl.NumberFormat(loc(locale), { numberingSystem: 'latn', ...opts }).format(Number(n))
}

/**
 * @param {number | null | undefined} ratio 0..1
 * @param {string} [locale]
 */
export function formatPercent(ratio, locale) {
  if (ratio == null || !Number.isFinite(Number(ratio))) return ''
  return new Intl.NumberFormat(loc(locale), {
    style: 'percent',
    maximumFractionDigits: 1,
    numberingSystem: 'latn',
  }).format(Number(ratio))
}

/**
 * HH:MM, 24-hour, Latin digits.
 * @param {string | number | Date | null | undefined} value ISO string, epoch ms or Date
 * @param {string} [locale]
 * @param {string} [timeZone]
 */
export function formatTime(value, locale, timeZone) {
  if (value == null || value === '') return ''
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  return new Intl.DateTimeFormat(loc(locale), {
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
    numberingSystem: 'latn',
    ...(timeZone ? { timeZone } : {}),
  }).format(d)
}

/**
 * Short date + time for "first seen / last seen".
 * @param {string | number | Date | null | undefined} value
 * @param {string} [locale]
 */
export function formatDateTimeShort(value, locale) {
  if (value == null || value === '') return ''
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  return new Intl.DateTimeFormat(loc(locale), {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
    numberingSystem: 'latn',
  }).format(d)
}
