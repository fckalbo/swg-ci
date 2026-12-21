import { Navigate, Route } from 'react-router-dom'
import { ConsoleSwitch, W8Only } from '../ConsoleSwitch.jsx'
import { RequireRole } from '../RequireRole.jsx'
import { lazyPage } from './lazy.jsx'

const RoleViewsPage = lazyPage(() => import('@/pages/Dashboard.jsx'))
const YourDashboardPage = lazyPage(() => import('@/pages/YourDashboard.jsx'))
const WallboardPage = lazyPage(() => import('@/pages/Wallboard.jsx'))
const OverviewPage = lazyPage(() => import('@/features/overview/OverviewPage.jsx'))

export const overviewRoutes = (
  <>
    {/* W8 console switch (SWG_CONSOLE_W8, app/consoleW8.js). On: "/" is Your dashboard (GET /api/user/dashboard,
        require_role("console")), the landing page once every role-view tile was carried by its role default
        or retired by name (features/dashboard/roleViewParity.test.js). Off or not known: "/" is what it was
        before W8C-4 (git 1ef5ea50^): the role landing, which falls back to the classic Overview. */}
    <Route path="/" element={<ConsoleSwitch on={<YourDashboardPage />} off={<RoleViewsPage />} />} />
    <Route path="/dashboard" element={<Navigate to="/" replace />} />
    {/* Role views and the NOC wallboard (W8C-4 routes): the same rule as role-views/access.js viewsForAuth and
        the nav (nav/overview.js); a refused role gets the refusal. Off, these routes lead to "/". */}
    <Route element={<W8Only />}>
      <Route element={<RequireRole need="role_views" pageName="Role views" />}>
        <Route path="/views" element={<RoleViewsPage />} />
      </Route>
      <Route element={<RequireRole need="noc_view" pageName="Wallboard" />}>
        <Route path="/wallboard" element={<WallboardPage />} />
      </Route>
    </Route>
    {/* Classic Overview — reachable for every signed-in role (W4-VIEWS); no RBAC widening. */}
    <Route path="/overview" element={<OverviewPage />} />
  </>
)
