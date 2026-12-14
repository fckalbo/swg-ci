import { Navigate, Route, useLocation } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'
import { dataLeaksRedirectTarget } from '@/features/data-leaks/lib/redirects.js'

const DataLeaksPage = lazyPage(() => import('@/pages/DataLeaks.jsx'))

function LegacyComplianceRedirect() {
  const { pathname, search } = useLocation()
  const target = dataLeaksRedirectTarget(pathname, search) || '/data-leaks'
  return <Navigate to={target} replace />
}

export const dataleakRoutes = (
  <>
    <Route element={<RequireRole need="audit_reader" />}>
      <Route element={<RequireModule module="dlp" />}>
        <Route path="/data-leaks" element={<DataLeaksPage />} />
      </Route>
      <Route path="/compliance/dlp" element={<LegacyComplianceRedirect />} />
    </Route>
  </>
)
