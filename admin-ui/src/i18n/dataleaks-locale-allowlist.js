/** Leaf keys that may match en-US in every locale (codes, product tokens). */
export const DLP_LOCALE_KEY_ALLOWLIST = new Set(['rulesTryResult', 'knownColClass', 'knownFlagsUnavailable'])

/** @param {string} path @param {string} value */
export function isDataleaksLocaleValueAllowlisted(path, value) {
  if (DLP_LOCALE_KEY_ALLOWLIST.has(path)) return true
  const v = (value || '').trim()
  if (v === 'SHA-256' || v === 'MinIO' || v === 'Amastan' || v === 'DLP') return true
  if (/^[\d.A-Za-z:*_%/-]+$/.test(v) && !/[a-z]{4,}/i.test(v.replace(/[/.:_-]/g, ''))) return true
  return false
}
