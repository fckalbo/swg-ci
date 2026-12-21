import { ErrorBoundary } from '@/app/ErrorBoundary.jsx'
import RoleLandingPage from '@/features/role-views/RoleLandingPage.jsx'

/** /wallboard: the NOC wallboard on a route of its own, whatever "/" shows. */
export default function WallboardRoute() {
  return (
    <ErrorBoundary>
      <RoleLandingPage view="noc" />
    </ErrorBoundary>
  )
}
