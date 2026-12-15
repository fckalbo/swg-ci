import { Navigate, Route, useLocation } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { lazyPage } from './lazy.jsx'
import { computersRedirectTarget } from '@/features/computers/lib/redirects.js'

const ComputersFleetPage = lazyPage(() => import('@/features/computers/ComputersFleetPage.jsx'))
const ComputerSoftwarePage = lazyPage(() => import('@/features/computers/ComputerSoftwarePage.jsx'))

function LegacyComputersRedirect() {
  const { pathname, search } = useLocation()
  const target = computersRedirectTarget(pathname, search.startsWith('?') ? search.slice(1) : search)
  if (!target) return <Navigate to="/computers" replace />
  return <Navigate to={target} replace />
}

export const computerRoutes = (
  <>
    {/* W4-H: helpdesk may open the fleet for agent status / re-enrol (server endpoint_reader). */}
    <Route element={<RequireRole need="endpoint_reader" pageName="Computers" />}>
      <Route path="/computers" element={<ComputersFleetPage />} />
      <Route path="/computers/:deviceId" element={<ComputersFleetPage />} />
    </Route>
    <Route element={<RequireRole need="admin" />}>
      <Route path="/computers/:deviceId/software" element={<ComputerSoftwarePage />} />
    </Route>
    <Route path="/endpoints" element={<LegacyComputersRedirect />} />
    <Route path="/endpoints/:deviceId/software" element={<LegacyComputersRedirect />} />
    <Route path="/endpoints/windows-agent" element={<LegacyComputersRedirect />} />
  </>
)
