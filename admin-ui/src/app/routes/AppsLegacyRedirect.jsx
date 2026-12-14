import { Navigate, useLocation } from 'react-router-dom'
import { appsRedirectTarget } from '@/features/apps/lib/redirects.js'

/** Maps legacy App access paths using `lib/redirects.js` (tested). */
export default function AppsLegacyRedirect() {
  const { pathname } = useLocation()
  const to = appsRedirectTarget(pathname)
  if (!to) return null
  return <Navigate to={to} replace />
}
