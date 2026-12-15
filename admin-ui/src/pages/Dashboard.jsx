import { ErrorBoundary } from '@/app/ErrorBoundary.jsx'
import RoleLandingPage from '@/features/role-views/RoleLandingPage.jsx'

/** Thin route wrapper — keeps `pages/` stable for router imports. */
export default function DashboardPage() {
  return (
    <ErrorBoundary>
      <RoleLandingPage />
    </ErrorBoundary>
  )
}
