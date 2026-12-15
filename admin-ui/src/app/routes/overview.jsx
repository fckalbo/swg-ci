import { Route } from 'react-router-dom'
import { lazyPage } from './lazy.jsx'

const DashboardPage = lazyPage(() => import('@/pages/Dashboard.jsx'))
const OverviewPage = lazyPage(() => import('@/features/overview/OverviewPage.jsx'))

export const overviewRoutes = (
  <>
    <Route path="/" element={<DashboardPage />} />
    {/* Classic Overview — reachable for every signed-in role (W4-VIEWS); no RBAC widening. */}
    <Route path="/overview" element={<OverviewPage />} />
  </>
)
