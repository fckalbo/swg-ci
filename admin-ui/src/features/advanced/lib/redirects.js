/** Legacy Advanced URLs → canonical Ksar routes (§19). */
export function advancedRedirectTarget(pathname) {
  if (pathname === '/honesty') return '/advanced/honesty'
  if (pathname === '/scripts') return '/advanced/scripts'
  if (pathname === '/security/intel') return '/advanced/intel'
  if (pathname === '/security/proxy-compliance') return '/advanced/proxy-compliance'
  if (pathname === '/security/urlvet-pack' || pathname === '/security/mail-pack') return '/advanced/packs'
  if (pathname === '/fleet/sites') return '/advanced/sites'
  if (pathname === '/runbooks') return '/advanced/runbooks'
  return null
}
