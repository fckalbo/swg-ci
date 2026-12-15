/** Leaf keys or values that may match en-US in every locale (codes, product tokens). */
export const COMPUTERS_LOCALE_KEY_ALLOWLIST = new Set(['enroll.serverHint', 'codesList.uses'])

/** @param {string} path @param {string} value */
export function isComputersLocaleValueAllowlisted(path, value) {
  if (COMPUTERS_LOCALE_KEY_ALLOWLIST.has(path)) return true
  const v = (value || '').trim()
  if (v === 'Windows' || v === 'GPO' || v === 'Intune' || v === 'PAC') return true
  if (/^[\d.A-Za-z:/_-]+$/.test(v)) return true
  return false
}
