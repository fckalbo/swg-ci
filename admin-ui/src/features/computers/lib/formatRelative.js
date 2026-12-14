/** @param {string | number | undefined | null} iso @param {string} [locale] */
export function formatRelativeHeartbeat(iso, locale) {
  const t = typeof iso === 'number' ? iso : Date.parse(String(iso || ''))
  if (Number.isNaN(t)) return ''
  const diff = Date.now() - t
  const sec = Math.round(diff / 1000)
  if (sec < 45) return new Intl.RelativeTimeFormat(locale, { style: 'short' }).format(0, 'second')
  const min = Math.round(sec / 60)
  if (min < 90) return new Intl.RelativeTimeFormat(locale, { style: 'short' }).format(-min, 'minute')
  const hr = Math.round(min / 60)
  if (hr < 48) return new Intl.RelativeTimeFormat(locale, { style: 'short' }).format(-hr, 'hour')
  const day = Math.round(hr / 24)
  return new Intl.RelativeTimeFormat(locale, { style: 'short' }).format(-day, 'day')
}
