import { Navigate, Route, useLocation } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'
import { advancedRedirectTarget } from '@/features/advanced/lib/redirects.js'
import { INTERNAL_MODULE } from '@/app/editionModules.js'

const HonestyGatesPage = lazyPage(() => import('@/features/advanced/HonestyGatesPage.jsx'))
const ScriptsPage = lazyPage(() => import('@/features/advanced/ScriptsPage.jsx'))
const ThreatIntelPage = lazyPage(() => import('@/features/advanced/ThreatIntelPage.jsx'))
const ProxyCompliancePage = lazyPage(() => import('@/features/advanced/ProxyCompliancePage.jsx'))
const OptionalPacksPage = lazyPage(() => import('@/features/advanced/OptionalPacksPage.jsx'))
const SitesPage = lazyPage(() => import('@/features/advanced/SitesPage.jsx'))
const RunbooksPage = lazyPage(() => import('@/features/advanced/RunbooksPage.jsx'))
const SecuritySaasPosturePage = lazyPage(() => import('@/pages/SecuritySaasPosture.jsx'))

function LegacyAdvancedRedirect() {
  const { pathname } = useLocation()
  const target = advancedRedirectTarget(pathname)
  if (!target) return <Navigate to="/advanced/honesty" replace />
  return <Navigate to={target} replace />
}

/** Advanced engineer tools (X01–X14). Role gates are in-page (X04). SaaS posture: roadmap ff_23, not in rail. */
export const advancedRoutes = (
  <>
    <Route path="/honesty" element={<LegacyAdvancedRedirect />} />
    <Route path="/scripts" element={<LegacyAdvancedRedirect />} />
    <Route path="/security/intel" element={<LegacyAdvancedRedirect />} />
    <Route path="/security/proxy-compliance" element={<LegacyAdvancedRedirect />} />
    <Route path="/security/urlvet-pack" element={<LegacyAdvancedRedirect />} />
    <Route path="/security/mail-pack" element={<LegacyAdvancedRedirect />} />
    <Route path="/fleet/sites" element={<LegacyAdvancedRedirect />} />
    <Route path="/runbooks" element={<LegacyAdvancedRedirect />} />
    <Route element={<RequireModule module={INTERNAL_MODULE} />}>
      <Route path="/advanced/honesty" element={<HonestyGatesPage />} />
      <Route path="/advanced/packs" element={<OptionalPacksPage />} />
      <Route path="/advanced/sites" element={<SitesPage />} />
    </Route>
    <Route path="/advanced/intel" element={<ThreatIntelPage />} />
    <Route path="/advanced/proxy-compliance" element={<ProxyCompliancePage />} />
    <Route path="/advanced/scripts" element={<ScriptsPage />} />
    <Route path="/advanced/runbooks" element={<RunbooksPage />} />
    <Route element={<RequireRole need="admin" />}>
      <Route element={<RequireModule module="casb" />}>
        <Route path="/security/saas-posture" element={<SecuritySaasPosturePage />} />
      </Route>
    </Route>
  </>
)
