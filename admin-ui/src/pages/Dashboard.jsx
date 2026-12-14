import { ErrorBoundary } from '@/app/ErrorBoundary.jsx'
import OverviewPage from '@/features/overview/OverviewPage.jsx'

/** Thin route wrapper — keeps `pages/` stable for router imports. */
export default function DashboardPage() {
  return (
    <ErrorBoundary>
      <OverviewPage />
    </ErrorBoundary>
  )
}
