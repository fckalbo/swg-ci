import { Navigate, Route } from 'react-router-dom'
import { lazyPage } from './lazy.jsx'
import { SetupRedirect } from '@/features/setup/SetupRedirect.jsx'

const SetupPage = lazyPage(() => import('@/pages/Setup.jsx'))

export const setupRoutes = (
  <>
    <Route path="/setup" element={<SetupPage />} />
    <Route path="/onboarding" element={<SetupRedirect />} />
    <Route path="/onboarding/*" element={<Navigate to="/setup" replace />} />
  </>
)
