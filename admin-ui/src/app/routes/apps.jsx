import { Route } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'
import AppsLegacyRedirect from './AppsLegacyRedirect.jsx'

const CloudAppsPage = lazyPage(() => import('@/features/apps/cloud/CloudAppsPage.jsx'))
const WhoCanReachWhatPage = lazyPage(() => import('@/features/apps/matrix/WhoCanReachWhatPage.jsx'))
const CloudRulesPage = lazyPage(() => import('@/features/apps/rules/CloudRulesPage.jsx'))
const InternalAppsPage = lazyPage(() => import('@/features/apps/internal/InternalAppsPage.jsx'))
const PhysicalAccessPage = lazyPage(() => import('@/features/access/physical-access/PhysicalAccessPage.jsx'))

const LEGACY_PATHS = [
  '/access/outside',
  '/access/matrix',
  '/access/entitlements',
  '/security/casb',
  '/access/inside',
  '/access/systems',
  '/access/private-apps',
]

export const appsRoutes = (
  <>
    <Route element={<RequireRole need="admin" />}>
      <Route element={<RequireModule module="casb" />}>
        <Route path="/apps/cloud" element={<CloudAppsPage />} />
        <Route path="/apps/cloud-rules" element={<CloudRulesPage />} />
      </Route>
      <Route element={<RequireModule module="ztna" />}>
        <Route path="/apps/who-can-reach-what" element={<WhoCanReachWhatPage />} />
        <Route path="/apps/internal" element={<InternalAppsPage />} />
      </Route>
      <Route path="/apps/physical-access" element={<PhysicalAccessPage />} />
      {LEGACY_PATHS.map((path) => (
        <Route key={path} path={path} element={<AppsLegacyRedirect />} />
      ))}
    </Route>
  </>
)
