import { ErrorBoundary } from '@/app/ErrorBoundary.jsx'
import DashboardPage from '@/features/dashboard/DashboardPage.jsx'

/**
 * Thin route wrapper for "/": "Your dashboard" over the per-person layout store (W8C-2). The role views
 * are its role defaults; they stay reachable on /views (W8C-4 round 2).
 */
export default function YourDashboardRoute() {
  return (
    <ErrorBoundary>
      <DashboardPage />
    </ErrorBoundary>
  )
}
