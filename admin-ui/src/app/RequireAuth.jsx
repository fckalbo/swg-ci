import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'

/**
 * Route guard: redirects unauthenticated users to `/login` after session hydration.
 */
export function RequireAuth() {
  const { isAuthenticated, hydrated } = useAuth()
  const { t } = useTranslation()
  const location = useLocation()
  if (!hydrated) {
    return (
      <div className="bg-background text-foreground flex min-h-full items-center justify-center p-8 text-sm">
        {t('shell.loadingSession')}
      </div>
    )
  }
  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: location }} />
  }
  return <Outlet />
}
