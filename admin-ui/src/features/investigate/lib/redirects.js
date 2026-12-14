/** Map legacy Investigate URLs to Ksar routes. */
export function investigateRedirectTarget(pathname, search = '') {
  if (pathname === '/traffic' || pathname === '/security-activity') {
    const params = new URLSearchParams(search)
    params.delete('tab')
    const qs = params.toString()
    return qs ? `/activity?${qs}` : '/activity'
  }
  if (pathname === '/audit') return '/admin-changes'
  return null
}
