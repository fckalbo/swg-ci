import { Navigate, Route, useLocation } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'
import { investigateRedirectTarget } from '@/features/investigate/lib/redirects.js'

const ActivityPage = lazyPage(() => import('@/features/investigate/activity/ActivityPage.jsx'))
const AdminChangesPage = lazyPage(() => import('@/features/investigate/admin-changes/AdminChangesPage.jsx'))
const CasesPage = lazyPage(() => import('@/features/investigate/cases/CasesPage.jsx'))
const CaseDetailPage = lazyPage(() => import('@/features/investigate/cases/CaseDetailPage.jsx'))
const ShadowItPage = lazyPage(() => import('@/pages/ShadowIt.jsx'))
const RbiSessionsPage = lazyPage(() => import('@/pages/RbiSessions.jsx'))

function LegacyInvestigateRedirect() {
  const { pathname, search } = useLocation()
  const target = investigateRedirectTarget(pathname, search.startsWith('?') ? search.slice(1) : search)
  if (!target) return <Navigate to="/activity" replace />
  return <Navigate to={target} replace />
}

export const investigateRoutes = (
  <>
    <Route element={<RequireRole need="activity_read" pageName="Activity" />}>
      <Route path="/activity" element={<ActivityPage />} />
      <Route path="/traffic" element={<LegacyInvestigateRedirect />} />
      <Route path="/security-activity" element={<LegacyInvestigateRedirect />} />
      <Route path="/audit" element={<LegacyInvestigateRedirect />} />
    </Route>
    <Route element={<RequireRole need="soc_reader" />}>
      <Route element={<RequireModule module="onestory" />}>
        <Route path="/cases" element={<CasesPage />} />
        <Route path="/cases/:caseId" element={<CaseDetailPage />} />
      </Route>
    </Route>
    <Route element={<RequireRole need="audit_reader" />}>
      <Route path="/admin-changes" element={<AdminChangesPage />} />
      <Route element={<RequireModule module="casb" />}>
        <Route path="/investigate/unapproved-apps" element={<ShadowItPage />} />
      </Route>
      <Route path="/analytics/shadow-it" element={<Navigate to="/investigate/unapproved-apps" replace />} />
    </Route>
    <Route element={<RequireRole need="admin_or_soc" />}>
      <Route element={<RequireModule module="rbi" />}>
        <Route path="/investigate/safe-browser" element={<RbiSessionsPage />} />
      </Route>
      <Route path="/tools/rbi" element={<Navigate to="/investigate/safe-browser" replace />} />
    </Route>
  </>
)
