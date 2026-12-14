/** Map legacy DLP / compliance URLs to Ksar Data leaks. */
export function dataLeaksRedirectTarget(pathname, search = '') {
  const params = new URLSearchParams(search)
  if (pathname === '/compliance/dlp' || pathname === '/compliance/dlp/') {
    const next = new URLSearchParams()
    const tab = params.get('tab')
    if (tab === 'policy' || tab === 'rules') next.set('tab', 'rules')
    if (params.get('view') === 'all') next.set('filter', 'all')
    const q = params.get('q')
    if (q) next.set('q', q)
    const suffix = next.toString() ? `?${next}` : ''
    return `/data-leaks${suffix}`
  }
  return null
}
