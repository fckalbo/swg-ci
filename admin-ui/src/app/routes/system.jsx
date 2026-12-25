import { Navigate, Route, useLocation, useParams } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { lazyPage } from './lazy.jsx'
import { systemRedirectTarget } from '@/features/system/lib/redirects.js'

const HealthPage = lazyPage(() => import('@/features/system/health/HealthPage.jsx'))
const TasksPage = lazyPage(() => import('@/features/tasks/TasksPage.jsx'))
const TaskDetailPage = lazyPage(() => import('@/features/tasks/TaskDetailPage.jsx'))
const CertificatesPage = lazyPage(() => import('@/features/system/certificates/CertificatesPage.jsx'))

function SystemTasksDetailRedirect() {
  const { id } = useParams()
  return <Navigate to={`/tasks/${id || ''}`} replace />
}
const NetworkPage = lazyPage(() => import('@/features/system/network/NetworkPage.jsx'))
const BackupPage = lazyPage(() => import('@/features/system/backup/BackupPage.jsx'))
const UpdatesPage = lazyPage(() => import('@/features/system/updates/UpdatesPage.jsx'))
const LogsPage = lazyPage(() => import('@/features/system/logs/LogsPage.jsx'))
const AlertsPage = lazyPage(() => import('@/features/system/alerts/AlertsPage.jsx'))
const SettingsHubPage = lazyPage(() => import('@/features/system/settings/SettingsHubPage.jsx'))
const AppearancePage = lazyPage(() => import('@/features/system/settings/AppearancePage.jsx'))
const EmailPage = lazyPage(() => import('@/features/system/settings/EmailPage.jsx'))
const RemoteAccessPage = lazyPage(() => import('@/features/system/settings/RemoteAccessPage.jsx'))
const LicencePage = lazyPage(() => import('@/features/system/settings/LicencePage.jsx'))
const RetentionPage = lazyPage(() => import('@/features/system/settings/RetentionPage.jsx'))
const TimedExceptionsPage = lazyPage(() => import('@/features/system/settings/TimedExceptionsPage.jsx'))
const AboutEditionPage = lazyPage(() => import('@/features/edition/AboutEditionPage.jsx'))
const OwnMonitoringPage = lazyPage(() => import('@/features/system/settings/OwnMonitoringPage.jsx'))
const GrafanaOffPage = lazyPage(() => import('@/features/system/settings/GrafanaOffPage.jsx'))

function SettingsLegacyRedirect() {
  const { search } = useLocation()
  const target = systemRedirectTarget('/settings', search.startsWith('?') ? search.slice(1) : search)
  if (target && target !== '/settings') return <Navigate to={target} replace />
  return <SettingsHubPage />
}

export const systemRoutes = (
  <>
    {/* system-health admits any console session (metrics_api.py:2347). */}
    <Route path="/health" element={<HealthPage />} />
    {/* Same role gate as Tasks API: sidecar/app/tasks/routes.py require_role("auditor"). */}
    <Route element={<RequireRole need="auditor" pageName="Tasks" />}>
      <Route path="/tasks" element={<TasksPage />} />
      <Route path="/tasks/:id" element={<TaskDetailPage />} />
    </Route>
    <Route path="/system/tasks" element={<Navigate to="/tasks" replace />} />
    <Route path="/system/tasks/:id" element={<SystemTasksDetailRedirect />} />
    <Route path="/system-health" element={<Navigate to="/health" replace />} />
    <Route element={<RequireRole need="auditor" pageName="About this edition" />}>
      <Route path="/about-edition" element={<AboutEditionPage />} />
    </Route>
    {/* Inbox is require_role("console"), scoped per role on the server (notifications/routes.py:43). */}
    <Route element={<RequireRole need="console" pageName="Alerts" />}>
      <Route path="/alerts" element={<AlertsPage />} />
      <Route path="/notifications" element={<Navigate to="/alerts" replace />} />
    </Route>
    {/* Settings hub + Appearance read and save GET/PUT /api/user/preferences, require_role("console") (user_prefs.py:92). */}
    <Route element={<RequireRole need="console" pageName="Settings" />}>
      <Route path="/settings" element={<SettingsLegacyRedirect />} />
      <Route path="/settings/appearance" element={<AppearancePage />} />
      <Route path="/preferences" element={<Navigate to="/settings/appearance" replace />} />
      {/* W9-6: GET/PUT /admin/monitoring/own are superadmin only (own_monitoring.py); the page opens for any
          console role and tells the others who can change it, with no call and no button. */}
      <Route path="/settings/own-monitoring" element={<OwnMonitoringPage />} />
    </Route>
    <Route element={<RequireRole need="admin" />}>
      <Route path="/settings/email" element={<EmailPage />} />
      <Route path="/settings/remote-access" element={<RemoteAccessPage />} />
      <Route path="/settings/licence" element={<LicencePage />} />
      <Route path="/settings/retention" element={<RetentionPage />} />
      <Route path="/settings/timed-exceptions" element={<TimedExceptionsPage />} />
      {/* W9-6: the sidebar's Grafana link (admin, superadmin) lands here once Grafana is off by choice. */}
      <Route path="/settings/own-monitoring/grafana" element={<GrafanaOffPage />} />
      <Route path="/settings/billing" element={<Navigate to="/settings/licence" replace />} />
      <Route path="/billing" element={<Navigate to="/settings/licence" replace />} />
      <Route path="/certificates" element={<CertificatesPage />} />
      <Route path="/network" element={<NetworkPage />} />
      <Route path="/network/dns" element={<Navigate to="/network?tab=name-servers" replace />} />
    </Route>
    <Route element={<RequireRole need="soc_reader" />}>
      <Route path="/logs" element={<LogsPage />} />
    </Route>
    <Route element={<RequireRole need="superadmin" />}>
      <Route path="/backup" element={<BackupPage />} />
      {/* W4-U: sidecar/app/update_api.py require_role("superadmin") on every update route. */}
      <Route path="/updates" element={<UpdatesPage />} />
    </Route>
  </>
)
