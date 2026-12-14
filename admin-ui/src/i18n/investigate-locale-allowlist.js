/** Leaf values allowed to match en-US in fr/ar (codes, product tokens). */
export const INVESTIGATE_LOCALE_KEY_ALLOWLIST = new Set([
  'cases.personPlaceholder',
  'activity.channel_api',
  'cases.tabSource.proxy',
  'cases.tabSource.dns',
  'cases.tabSource.pilot',
])

/** @param {string} path @param {string} value */
export function isInvestigateLocaleValueAllowlisted(path, value) {
  if (INVESTIGATE_LOCALE_KEY_ALLOWLIST.has(path)) return true
  const v = (value || '').trim()
  if (v === 'CSV' || v === 'API' || v === 'DNS' || v === 'Proxy' || v === 'Pilot' || v === 'FF_CORRELATOR_ENABLED') return true
  if (/^[\d.A-Za-z@_:/\\-]+$/.test(v) && v.length < 40) return true
  return false
}
