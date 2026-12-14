import { Navigate, useLocation } from 'react-router-dom'
import { setupRedirectTarget } from '@/features/setup/lib/setupRedirects.js'

export function setupRedirectComponent() {
  return <SetupRedirect />
}

export function SetupRedirect() {
  const { pathname, search } = useLocation()
  const target = setupRedirectTarget(pathname, search)
  if (!target) return null
  return <Navigate to={target} replace />
}
