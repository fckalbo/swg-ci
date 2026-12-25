/**
 * Leaf keys or values that may match en-US in every locale (product names, codes, hostnames).
 */
export const PROTECT_LOCALE_KEY_ALLOWLIST = new Set([
  'email.disconnectConfirmWord',
  // RULING (CTO) W9-5B CONSOLE ARABIC #4: "{{reason}}: {{count}}" in ar-SA, exactly as en-US.
  'mailSettings.pdPages.reasonCount',
  'rules.domainPlaceholder',
  'testSite.urlPlaceholder',
])

/** @param {string} path @param {string} value */
export function isProtectLocaleValueAllowlisted(path, value) {
  if (PROTECT_LOCALE_KEY_ALLOWLIST.has(path)) return true
  const v = (value || '').trim()
  if (v === 'ClamAV' || v === 'DISCONNECT' || v === 'URL' || v === 'Pack') return true
  if (v === 'vendor.example.com' || v === 'https://example.com') return true
  if (/^[\d.A-Za-z:/_-]+$/.test(v) && !/[a-z]{4,}/i.test(v.replace(/[/.:]/g, ''))) return true
  return false
}
