/** Map legacy endpoint URLs to canonical computers routes. */
export function computersRedirectTarget(pathname, search = '') {
  const params = new URLSearchParams(search)

  const softwareMatch = pathname.match(/^\/endpoints\/([^/]+)\/software\/?$/)
  if (softwareMatch) {
    return `/computers/${encodeURIComponent(softwareMatch[1])}/software`
  }

  if (pathname === '/endpoints/windows-agent' || pathname === '/endpoints/windows-agent/') {
    return '/computers'
  }

  if (pathname === '/endpoints' || pathname === '/endpoints/') {
    const q = params.get('q')
    if (q) return `/computers?q=${encodeURIComponent(q)}`
    return '/computers'
  }

  return null
}
