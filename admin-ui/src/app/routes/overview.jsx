import { Route } from 'react-router-dom'
import { lazyPage } from './lazy.jsx'

const DashboardPage = lazyPage(() => import('@/pages/Dashboard.jsx'))

export const overviewRoutes = (
  <>
    <Route path="/" element={<DashboardPage />} />
  </>
)
