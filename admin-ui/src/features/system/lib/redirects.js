/**
 * Legacy System URLs → Ksar routes (design note §13–14).
 * @param {string} pathname
 * @param {string} searchRaw query without leading ?
 */
export function systemRedirectTarget(pathname, searchRaw = '') {
  const params = new URLSearchParams(searchRaw)
  const view = params.get('view')
  if (pathname === '/settings/billing' || view === 'billing') return '/settings/licence'
  if (view === 'remote') return '/settings/remote-access'
  if (view === 'email') return '/settings/email'
  if (view === 'network') return '/network'
  if (view === 'notifications') return '/alerts?tab=how-often'
  if (pathname === '/preferences') return '/settings/appearance'
  if (pathname === '/billing') return '/settings/licence'
  if (pathname === '/system-health') return '/health'
  if (pathname === '/notifications') return '/alerts'
  return null
}
