/** Map legacy Protect web URLs to canonical Ksar routes. */
export function protectRedirectTarget(pathname, search = '') {
  const params = new URLSearchParams(search)
  if (pathname === '/policies' || pathname === '/policies/') {
    const view = params.get('view')
    const next = new URLSearchParams()
    if (view === 'bulk') next.set('import', '1')
    if (view === 'sni') next.set('filter', 'sni')
    if (view === 'blocklist') next.set('filter', 'block')
    const q = params.get('q')
    if (q) next.set('q', q)
    const suffix = next.toString() ? `?${next}` : ''
    return `/rules${suffix}`
  }
  if (pathname === '/policies/whitelist-tools') return '/rules?import=1'
  if (pathname === '/policies/categories') return '/categories'
  if (pathname === '/policy/packs') return '/sector-packs'
  if (pathname === '/wildcards') {
    const tab = params.get('tab')
    if (tab === 'active') return '/access-requests?tab=approved'
    if (tab === 'review') return '/access-requests'
    return '/access-requests'
  }
  if (pathname === '/appeals') return '/access-requests'
  if (pathname === '/tools/test-url') return '/test-site'
  if (pathname === '/network/sni-bypass') return '/rules?filter=sni'
  if (pathname === '/email-security' || pathname === '/integrations/email') return '/email-links'
  if (pathname === '/security' || pathname === '/security/antivirus') return '/protect/file-scanning'
  if (pathname === '/security/dns') return '/protect/dns-blocking'
  if (pathname === '/security/phish') return '/protect/phishing'
  if (pathname === '/policy/readable-rules') return '/protect/readable-rules'
  return null
}
