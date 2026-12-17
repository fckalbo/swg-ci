// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { advancedRoutes } from './routes/advanced.jsx'
import { aiRoutes } from './routes/ai.jsx'
import { appsRoutes } from './routes/apps.jsx'
import { computerRoutes } from './routes/computers.jsx'
import { dataleakRoutes } from './routes/dataleaks.jsx'
import { investigateRoutes } from './routes/investigate.jsx'
import { overviewRoutes } from './routes/overview.jsx'
import { peopleRoutes } from './routes/people.jsx'
import { protectRoutes } from './routes/protect.jsx'
import { reportsRoutes } from './routes/reports.jsx'
import { setupRoutes } from './routes/setup.jsx'
import { systemRoutes } from './routes/system.jsx'

vi.mock('./routes/lazy.jsx', () => ({
  lazyPage: () =>
    function RoutePageStub() {
      return <div data-testid="route-page" />
    },
}))

vi.mock('@/pages/Settings.jsx', () => ({
  default: function SettingsStub() {
    return <div data-testid="route-page" />
  },
}))

vi.mock('@/pages/NotFound.jsx', () => ({
  default: () => <div data-testid="not-found" />,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    hydrated: true,
    isAuthenticated: true,
    isAdmin: true,
    isSuperadmin: true,
    canAuditRead: true,
    canPolicyEdit: true,
    isCategoryBlockingEnabled: true,
  }),
}))

/** @type {{ pathname: string, search: string }} */
let captured = { pathname: '', search: '' }

function LocationSpy() {
  const loc = useLocation()
  captured = { pathname: loc.pathname, search: loc.search }
  return null
}

function RouteHarness({ initialEntry }) {
  return (
    <MemoryRouter initialEntries={[initialEntry]}>
      <LocationSpy />
      <Routes>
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
        {setupRoutes}
        <Route path="*" element={<div data-testid="not-found" />} />
      </Routes>
    </MemoryRouter>
  )
}

/**
 * @param {string} entry
 */
async function visit(entry) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(<RouteHarness initialEntry={entry} />)
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50))
  })
  root.unmount()
  document.body.removeChild(container)
  return { ...captured }
}

/** @type {[string, string, string][]} [from, pathname, search] */
const REDIRECT_CASES = [
  ['/honesty', '/advanced/honesty', ''],
  ['/scripts', '/advanced/scripts', ''],
  ['/security/intel', '/advanced/intel', ''],
  ['/security/proxy-compliance', '/advanced/proxy-compliance', ''],
  ['/security/urlvet-pack', '/advanced/packs', ''],
  ['/security/mail-pack', '/advanced/packs', ''],
  ['/fleet/sites', '/advanced/sites', ''],
  ['/runbooks', '/advanced/runbooks', ''],
  ['/policies', '/rules', ''],
  ['/policies?view=bulk', '/rules', '?import=1'],
  ['/policies?view=sni', '/rules', '?filter=sni'],
  ['/policies?view=blocklist', '/rules', '?filter=block'],
  ['/policies/whitelist-tools', '/rules', '?import=1'],
  ['/policies/categories', '/categories', ''],
  ['/policy/packs', '/sector-packs', ''],
  ['/wildcards', '/access-requests', ''],
  ['/wildcards?tab=active', '/access-requests', '?tab=approved'],
  ['/wildcards?tab=review', '/access-requests', ''],
  ['/appeals', '/access-requests', ''],
  ['/tools/test-url', '/test-site', ''],
  ['/email-security', '/email-links', ''],
  ['/integrations/email', '/email-links', ''],
  ['/security', '/protect/file-scanning', ''],
  ['/security/antivirus', '/protect/file-scanning', ''],
  ['/security/dns', '/protect/dns-blocking', ''],
  ['/security/phish', '/protect/phishing', ''],
  ['/policy/readable-rules', '/protect/readable-rules', ''],
  ['/network/sni-bypass', '/rules', '?filter=sni'],
  ['/identity', '/directory', ''],
  ['/identity/ldap', '/directory', '?tab=connection'],
  ['/identity/directory-users', '/directory', '?tab=people'],
  ['/access/directory', '/directory', ''],
  ['/access/groups', '/groups', ''],
  ['/admin', '/admins', ''],
  ['/administration/users', '/admins', ''],
  ['/endpoints/windows-agent', '/computers', ''],
  ['/access/outside', '/apps/cloud', ''],
  ['/access/matrix', '/apps/who-can-reach-what', ''],
  ['/access/entitlements', '/apps/who-can-reach-what', ''],
  ['/security/casb', '/apps/cloud-rules', ''],
  ['/access/inside', '/apps/internal', ''],
  ['/access/systems', '/apps/internal', ''],
  ['/access/private-apps', '/apps/internal', ''],
  ['/security-activity', '/activity', ''],
  ['/analytics/shadow-it', '/investigate/unapproved-apps', ''],
  ['/tools/rbi', '/investigate/safe-browser', ''],
  ['/system-health', '/health', ''],
  ['/notifications', '/alerts', ''],
  ['/preferences', '/settings/appearance', ''],
  ['/settings/billing', '/settings/licence', ''],
  ['/network/dns', '/network', '?tab=name-servers'],
  ['/', '/', ''],
  ['/overview', '/overview', ''],
  ['/onboarding', '/setup', ''],
  ['/endpoints', '/computers', ''],
  ['/traffic', '/activity', ''],
  ['/cases', '/cases', ''],
  ['/compliance/dlp', '/data-leaks', ''],
  ['/reports', '/reports', ''],
  ['/health', '/health', ''],
  ['/certificates', '/certificates', ''],
  ['/backup', '/backup', ''],
  ['/updates', '/updates', ''],
  ['/logs', '/logs', ''],
  ['/settings', '/settings', ''],
  ['/audit', '/admin-changes', ''],
  ['/activity', '/activity', ''],
  ['/computers', '/computers', ''],
  ['/data-leaks', '/data-leaks', ''],
  ['/setup', '/setup', ''],
  ['/admin-changes', '/admin-changes', ''],
  ['/rules', '/rules', ''],
  ['/test-site', '/test-site', ''],
  ['/directory', '/directory', ''],
  ['/groups', '/groups', ''],
  ['/admins', '/admins', ''],
  ['/apps/cloud', '/apps/cloud', ''],
  ['/advanced/honesty', '/advanced/honesty', ''],
  ['/advanced/packs', '/advanced/packs', ''],
]

/** @type {string[]} */
const KEPT_ROUTES = [
  '/security/webhooks',
  '/integrations/log-export',
  '/audit/bundle',
  '/endpoints/device-1/software',
  '/computers/device-1/software',
  '/advanced/honesty',
  '/reports',
  '/health',
  '/reports/siem',
  '/reports/case-webhooks',
  '/ai/tools',
  '/ai/rules',
  '/ai/proof',
]

describe('route coverage (MemoryRouter + app route fragments)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it.each(REDIRECT_CASES)('%s → %s%s', async (from, pathname, search) => {
    const loc = await visit(from)
    expect(loc.pathname).toBe(pathname)
    expect(loc.search).toBe(search)
  })

  it.each(KEPT_ROUTES)('%s renders a page (not NotFound)', async (path) => {
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={[path]}>
          <LocationSpy />
          <Routes>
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
            {setupRoutes}
            <Route path="*" element={<div data-testid="not-found" />} />
          </Routes>
        </MemoryRouter>,
      )
      await new Promise((r) => setTimeout(r, 200))
    })
    expect(container.querySelector('[data-testid="not-found"]')).toBeNull()
    expect(container.querySelector('[data-testid="route-page"]')).not.toBeNull()
    root.unmount()
  })

})
