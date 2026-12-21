import { ErrorBoundary } from '@/app/ErrorBoundary.jsx'
import RoleLandingPage from '@/features/role-views/RoleLandingPage.jsx'

/** Thin route wrapper for /views (the role views); "/" is Your dashboard (pages/YourDashboard.jsx). */
export default function DashboardPage() {
  return (
    <ErrorBoundary>
      <RoleLandingPage />
    </ErrorBoundary>
  )
}
