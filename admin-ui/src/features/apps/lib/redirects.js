/** Legacy App access URLs → Ksar routes (§17 / §19). */

const LEGACY = [
  ['/access/outside', '/apps/cloud'],
  ['/access/matrix', '/apps/who-can-reach-what'],
  ['/access/entitlements', '/apps/who-can-reach-what'],
  ['/security/casb', '/apps/cloud-rules'],
  ['/access/inside', '/apps/internal'],
  ['/access/systems', '/apps/internal'],
  ['/access/private-apps', '/apps/internal'],
]

/**
 * @param {string} pathname
 * @returns {string | null}
 */
export function appsRedirectTarget(pathname) {
  const hit = LEGACY.find(([from]) => from === pathname)
  return hit ? hit[1] : null
}
