import { Navigate, Route } from 'react-router-dom'
import { RequireRole } from '../RequireRole.jsx'
import { lazyPage } from './lazy.jsx'

const RoleViewsPage = lazyPage(() => import('@/pages/Dashboard.jsx'))
const YourDashboardPage = lazyPage(() => import('@/pages/YourDashboard.jsx'))
const WallboardPage = lazyPage(() => import('@/pages/Wallboard.jsx'))
const OverviewPage = lazyPage(() => import('@/features/overview/OverviewPage.jsx'))

export const overviewRoutes = (
  <>
    {/* W8C: "/" is Your dashboard (GET /api/user/dashboard, require_role("console")). It became the landing
        page only once every role-view tile was carried by its role default or retired by name
        (features/dashboard/roleViewParity.test.js). */}
    <Route path="/" element={<YourDashboardPage />} />
    <Route path="/dashboard" element={<Navigate to="/" replace />} />
    {/* Role views and the NOC wallboard: the same rule as role-views/access.js viewsForAuth and the nav
        (nav/overview.js). A refused role gets the refusal, never a silent remap to another view. */}
    <Route element={<RequireRole need="role_views" pageName="Role views" />}>
      <Route path="/views" element={<RoleViewsPage />} />
    </Route>
    <Route element={<RequireRole need="noc_view" pageName="Wallboard" />}>
      <Route path="/wallboard" element={<WallboardPage />} />
    </Route>
    {/* Classic Overview — reachable for every signed-in role (W4-VIEWS); no RBAC widening. */}
    <Route path="/overview" element={<OverviewPage />} />
  </>
)
