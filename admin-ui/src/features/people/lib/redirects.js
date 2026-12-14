/** Legacy People & devices URLs → canonical Ksar routes. */
export function peopleRedirectTarget(pathname, search = '') {
  const params = new URLSearchParams(search)
  if (pathname === '/identity' || pathname === '/identity/') return '/directory'
  if (pathname === '/identity/ldap') return '/directory?tab=connection'
  if (pathname === '/identity/directory-users') return '/directory?tab=people'
  if (pathname === '/access/directory') return '/directory'
  if (pathname === '/access/groups') return '/groups'
  if (pathname === '/administration/users' || pathname === '/admin') return '/admins'
  if (pathname === '/identity/directory-users/') return '/directory?tab=people'
  const tab = params.get('tab')
  if (pathname === '/directory' && tab === 'configuration') {
    const next = new URLSearchParams(search)
    next.set('tab', 'connection')
    return `/directory?${next}`
  }
  if (pathname === '/directory' && tab === 'users') {
    const next = new URLSearchParams(search)
    next.set('tab', 'people')
    return `/directory?${next}`
  }
  return null
}
