import { Navigate, Route } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'

const ReportsPage = lazyPage(() => import('@/features/reports/ReportsPage.jsx'))
const AuditEvidencePage = lazyPage(() => import('@/features/reports/AuditEvidencePage.jsx'))
const SiemForwardingPage = lazyPage(() => import('@/features/reports/SiemForwardingPage.jsx'))
const CaseWebhooksPage = lazyPage(() => import('@/features/reports/CaseWebhooksPage.jsx'))
const ShadowItPage = lazyPage(() => import('@/pages/ShadowIt.jsx'))
const RbiSessionsPage = lazyPage(() => import('@/pages/RbiSessions.jsx'))

export const reportsRoutes = (
  <>
    <Route element={<RequireRole need="audit_reader" />}>
      <Route path="/reports" element={<ReportsPage />} />
      <Route path="/reports/audit-evidence" element={<AuditEvidencePage />} />
      <Route path="/audit/bundle" element={<Navigate to="/reports/audit-evidence" replace />} />
      <Route element={<RequireModule module="casb" />}>
        <Route path="/investigate/unapproved-apps" element={<ShadowItPage />} />
      </Route>
      <Route path="/analytics/shadow-it" element={<Navigate to="/investigate/unapproved-apps" replace />} />
    </Route>
    <Route element={<RequireRole need="admin" />}>
      <Route path="/reports/siem" element={<SiemForwardingPage />} />
      <Route element={<RequireModule module="onestory" />}>
        <Route path="/reports/case-webhooks" element={<CaseWebhooksPage />} />
      </Route>
      <Route path="/integrations/log-export" element={<Navigate to="/reports/siem" replace />} />
      <Route path="/security/webhooks" element={<Navigate to="/reports/case-webhooks" replace />} />
      <Route element={<RequireModule module="rbi" />}>
        <Route path="/investigate/safe-browser" element={<RbiSessionsPage />} />
      </Route>
      <Route path="/tools/rbi" element={<Navigate to="/investigate/safe-browser" replace />} />
    </Route>
  </>
)
