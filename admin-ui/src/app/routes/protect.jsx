import { Navigate, Route, useLocation } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'
import { protectRedirectTarget } from '@/features/protect/lib/redirects.js'

const RulesPage = lazyPage(() => import('@/features/protect/rules/RulesPage.jsx'))
const TestSitePage = lazyPage(() => import('@/features/protect/test-site/TestSitePage.jsx'))
const AccessRequestsPage = lazyPage(() => import('@/features/protect/access-requests/AccessRequestsPage.jsx'))
const CategoriesPage = lazyPage(() => import('@/features/protect/categories/CategoriesPage.jsx'))
const SectorPacksPage = lazyPage(() => import('@/features/protect/sector-packs/SectorPacksPage.jsx'))
const EmailLinksPage = lazyPage(() => import('@/features/protect/email-links/EmailLinksPage.jsx'))
const FileScanningPage = lazyPage(() => import('@/features/protect/standard/FileScanningPage.jsx'))
const DnsBlockingPage = lazyPage(() => import('@/features/protect/standard/DnsBlockingPage.jsx'))
const PhishingPage = lazyPage(() => import('@/features/protect/standard/PhishingPage.jsx'))
const ReadableRulesPage = lazyPage(() => import('@/features/protect/standard/ReadableRulesPage.jsx'))
function LegacyProtectRedirect() {
  const { pathname, search } = useLocation()
  const target = protectRedirectTarget(pathname, search.startsWith('?') ? search.slice(1) : search)
  if (!target) return <Navigate to="/rules" replace />
  return <Navigate to={target} replace />
}

export const protectRoutes = (
  <>
    <Route element={<RequireRole need="policy_editor" pageName="Test a site" />}>
      <Route path="/test-site" element={<TestSitePage />} />
    </Route>
    <Route element={<RequireRole need="policy_view" pageName="Rules" />}>
      <Route path="/rules" element={<RulesPage />} />
      <Route path="/sector-packs" element={<SectorPacksPage />} />
      <Route path="/protect/readable-rules" element={<ReadableRulesPage />} />
    </Route>
    <Route path="/policies" element={<LegacyProtectRedirect />} />
    <Route path="/policies/whitelist-tools" element={<LegacyProtectRedirect />} />
    <Route path="/policy/packs" element={<LegacyProtectRedirect />} />
    <Route path="/tools/test-url" element={<LegacyProtectRedirect />} />
    <Route path="/network/sni-bypass" element={<LegacyProtectRedirect />} />
    <Route path="/policy/readable-rules" element={<LegacyProtectRedirect />} />
    <Route element={<RequireRole need="appeals_view" pageName="Access requests" />}>
      <Route path="/access-requests" element={<AccessRequestsPage />} />
    </Route>
    <Route path="/wildcards" element={<LegacyProtectRedirect />} />
    <Route path="/appeals" element={<LegacyProtectRedirect />} />
    <Route element={<RequireRole need="policy_editor" />}>
      <Route path="/categories" element={<CategoriesPage />} />
    </Route>
    <Route path="/policies/categories" element={<LegacyProtectRedirect />} />
    <Route element={<RequireRole need="admin" />}>
      <Route element={<RequireModule module="mail" />}>
        <Route path="/email-links" element={<EmailLinksPage />} />
      </Route>
      <Route element={<RequireModule module="filescan" />}>
        <Route path="/protect/file-scanning" element={<FileScanningPage />} />
      </Route>
      <Route element={<RequireModule module="dns" />}>
        <Route path="/protect/dns-blocking" element={<DnsBlockingPage />} />
      </Route>
      <Route path="/protect/phishing" element={<PhishingPage />} />
    </Route>
    <Route path="/email-security" element={<LegacyProtectRedirect />} />
    <Route path="/integrations/email" element={<LegacyProtectRedirect />} />
    <Route path="/security/antivirus" element={<LegacyProtectRedirect />} />
    <Route path="/security" element={<LegacyProtectRedirect />} />
    <Route path="/security/dns" element={<LegacyProtectRedirect />} />
    <Route path="/security/phish" element={<LegacyProtectRedirect />} />
  </>
)
