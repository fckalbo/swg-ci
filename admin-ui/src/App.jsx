import { lazy, Suspense } from 'react'
import { Route, Routes } from 'react-router-dom'
import { ErrorBoundary } from './app/ErrorBoundary.jsx'
import { RequireAuth } from './app/RequireAuth.jsx'
import AppLayout from './app/AppLayout.jsx'
import LoginPage from './pages/Login.jsx'
import AuthCallback from './features/auth/Callback.jsx'
import { Skeleton } from '@/components/ui/skeleton'
import { advancedRoutes } from './app/routes/advanced.jsx'
import { aiRoutes } from './app/routes/ai.jsx'
import { appsRoutes } from './app/routes/apps.jsx'
import { computerRoutes } from './app/routes/computers.jsx'
import { dataleakRoutes } from './app/routes/dataleaks.jsx'
import { investigateRoutes } from './app/routes/investigate.jsx'
import { overviewRoutes } from './app/routes/overview.jsx'
import { peopleRoutes } from './app/routes/people.jsx'
import { protectRoutes } from './app/routes/protect.jsx'
import { reportsRoutes } from './app/routes/reports.jsx'
import { setupRoutes } from './app/routes/setup.jsx'
import { systemRoutes } from './app/routes/system.jsx'
import './shared/lib/api.js'

const NotFoundPage = lazy(() => import('./pages/NotFound.jsx'))
const KsarGallery = import.meta.env.DEV ? lazy(() => import('./components/ksar/KsarGallery.jsx')) : null
const ProtectPreview = import.meta.env.DEV ? lazy(() => import('./features/protect/dev/ProtectPreview.jsx')) : null
const OverviewPreview = import.meta.env.DEV ? lazy(() => import('./features/overview/dev/OverviewPreview.jsx')) : null
const InvestigatePreview = import.meta.env.DEV
  ? lazy(() => import('./features/investigate/dev/InvestigatePreview.jsx'))
  : null
const ComputersPreview = import.meta.env.DEV ? lazy(() => import('./features/computers/dev/ComputersPreview.jsx')) : null
const PeoplePreview = import.meta.env.DEV ? lazy(() => import('./features/people/dev/PeoplePreview.jsx')) : null
const DataLeaksPreview = import.meta.env.DEV ? lazy(() => import('./features/data-leaks/dev/DataLeaksPreview.jsx')) : null
const SystemPreview = import.meta.env.DEV ? lazy(() => import('./features/system/dev/SystemPreview.jsx')) : null
const AppsPreview = import.meta.env.DEV ? lazy(() => import('./features/apps/dev/AppsPreview.jsx')) : null
const AdvancedPreview = import.meta.env.DEV ? lazy(() => import('./features/advanced/dev/AdvancedPreview.jsx')) : null
const SetupPreviewDark = import.meta.env.DEV ? lazy(() => import('./features/setup/dev/SetupPreview.jsx')) : null
const SetupPreviewRtl = import.meta.env.DEV ? lazy(() => import('./features/setup/dev/SetupPreviewRtl.jsx')) : null
const SetupScreenshotHarness = import.meta.env.DEV
  ? lazy(() => import('./features/setup/dev/SetupScreenshotHarness.jsx'))
  : null

function PageFallback() {
  return (
    <div className="p-6">
      <Skeleton className="mb-4 h-8 w-48" />
      <Skeleton className="h-64 w-full" />
    </div>
  )
}

function maybeDev(Page, path) {
  if (!import.meta.env.DEV || !Page) return null
  return (
    <Route
      path={path}
      element={
        <Suspense fallback={<PageFallback />}>
          <Page />
        </Suspense>
      }
    />
  )
}

export default function App() {
  return (
    <ErrorBoundary>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/callback" element={<AuthCallback />} />
        {maybeDev(KsarGallery, '/dev/ksar')}
        {maybeDev(ProtectPreview, '/dev/protect')}
        {maybeDev(OverviewPreview, '/dev/overview')}
        {maybeDev(InvestigatePreview, '/dev/investigate')}
        {maybeDev(ComputersPreview, '/dev/computers')}
        {maybeDev(PeoplePreview, '/dev/people')}
        {maybeDev(DataLeaksPreview, '/dev/data-leaks')}
        {maybeDev(SystemPreview, '/dev/system')}
        {maybeDev(AppsPreview, '/dev/apps')}
        {maybeDev(AdvancedPreview, '/dev/advanced')}
        {maybeDev(SetupPreviewDark, '/dev/setup')}
        {maybeDev(SetupPreviewRtl, '/dev/setup-rtl')}
        {import.meta.env.DEV && SetupScreenshotHarness ? (
          <>
            <Route
              path="/dev/setup-mock-light"
              element={
                <Suspense fallback={<PageFallback />}>
                  <SetupScreenshotHarness theme="light" locale="en-US" />
                </Suspense>
              }
            />
            <Route
              path="/dev/setup-mock-dark"
              element={
                <Suspense fallback={<PageFallback />}>
                  <SetupScreenshotHarness theme="dark" locale="en-US" />
                </Suspense>
              }
            />
            <Route
              path="/dev/setup-mock-rtl"
              element={
                <Suspense fallback={<PageFallback />}>
                  <SetupScreenshotHarness theme="light" locale="ar-SA" />
                </Suspense>
              }
            />
          </>
        ) : null}
        <Route element={<RequireAuth />}>
          {setupRoutes}
          <Route element={<AppLayout />}>
            {overviewRoutes}
            {protectRoutes}
            {peopleRoutes}
            {computerRoutes}
            {appsRoutes}
            {investigateRoutes}
            {dataleakRoutes}
            {reportsRoutes}
            {systemRoutes}
            {advancedRoutes}
            {aiRoutes}
            <Route path="*" element={<Suspense fallback={<PageFallback />}><NotFoundPage /></Suspense>} />
          </Route>
        </Route>
      </Routes>
    </ErrorBoundary>
  )
}
