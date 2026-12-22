/**
 * W4-R R3/R4: soc_analyst UI must only offer surfaces the server admits.
 * Table cites server file:line for every offered nav item / Overview / shell panel.
 * Auditor and admin nav snapshots must stay unchanged when soc flags narrow.
 */
import { describe, expect, it } from 'vitest'
import { roleFlagsFromRoles } from './consoleRoles.js'
import { NAV_SECTIONS, visibleItems, roleLabelKey } from './navConfig.js'
import { overviewPanelAccess, OVERVIEW_PANEL_SERVER } from './overviewPanelAccess.js'
import { shellSurfaceAccess, SHELL_SURFACE_SERVER } from './shellSurfaceAccess.js'

// consoleW8: the W8 console switch, on here (AppLayout passes the boolean; nav/overview.js is fail-closed).
const mods = { isModuleOn: () => true, moduleState: () => 'on', consoleW8: true }

function accessFor(roles) {
  return { ...roleFlagsFromRoles(roles), ...mods }
}

function navPaths(access, opts = { advanced: true }) {
  const out = []
  for (const section of NAV_SECTIONS) {
    if (section.to) out.push(section.to)
    for (const entry of visibleItems(section.items, access, opts)) out.push(entry.to)
  }
  return out
}

/** Frozen auditor/admin rails — must match post-fix (soc narrowing must not touch them). */
const AUDITOR_NAV_SNAPSHOT = [
  '/',
  // W8C-4: Overview lists Your dashboard ("/"), the role views and the NOC wallboard.
  '/',
  '/views',
  '/wallboard',
  '/rules',
  '/access-requests',
  '/sector-packs',
  '/protect/readable-rules',
  '/ai/tools',
  '/ai/rules',
  '/ai/proof',
  '/directory',
  '/computers',
  '/activity',
  '/cases',
  '/data-leaks',
  '/investigate/unapproved-apps',
  '/admin-changes',
  '/reports',
  '/reports/audit-evidence',
  '/health',
  '/tasks',
  '/alerts',
  '/settings',
  '/logs',
  '/about-edition',
  '/advanced/runbooks',
]

const ADMIN_NAV_SNAPSHOT = [
  '/',
  '/',
  '/views',
  '/wallboard',
  '/rules',
  '/test-site',
  '/access-requests',
  '/categories',
  '/sector-packs',
  '/email-links',
  '/protect/file-scanning',
  '/protect/dns-blocking',
  '/protect/phishing',
  '/protect/readable-rules',
  '/ai/tools',
  '/ai/rules',
  '/ai/proof',
  '/directory',
  '/groups',
  '/computers',
  '/apps/internal',
  '/apps/cloud',
  '/apps/who-can-reach-what',
  '/apps/cloud-rules',
  '/apps/physical-access',
  '/activity',
  '/cases',
  '/data-leaks',
  '/investigate/unapproved-apps',
  '/investigate/safe-browser',
  '/admin-changes',
  '/reports',
  '/reports/audit-evidence',
  '/reports/siem',
  '/reports/case-webhooks',
  '/health',
  '/tasks',
  '/certificates',
  '/network',
  '/alerts',
  '/settings',
  '/logs',
  '/about-edition',
  '/advanced/honesty',
  '/advanced/intel',
  '/advanced/proxy-compliance',
  '/advanced/packs',
  '/advanced/sites',
  '/advanced/runbooks',
]

/**
 * Every soc-offered investigate/system page → a server route whose gate admits soc.
 */
const SOC_NAV_SERVER = [
  {
    // W8C-2/4: Your dashboard ("/"); the server picks the widgets the role may read.
    path: '/',
    route: 'GET /api/user/dashboard',
    gate: 'console',
    cite: 'sidecar/app/dashboard/routes.py:332',
  },
  {
    path: '/activity',
    route: 'GET /api/dashboard/traffic-requests',
    gate: 'activity_read',
    cite: 'sidecar/app/metrics_api.py:755',
  },
  {
    path: '/logs',
    route: 'GET /api/logs/services',
    gate: 'soc_reader',
    cite: 'sidecar/app/logs_api.py:106',
  },
  {
    path: '/cases',
    route: 'GET /api/v1/cases',
    gate: 'soc_reader',
    cite: 'sidecar/app/correlation/routes.py:54',
  },
  {
    path: '/data-leaks',
    route: 'GET /api/v1/admin/dlp/events',
    gate: 'soc_reader',
    cite: 'sidecar/app/routes/dlp_events.py:150',
  },
  {
    path: '/investigate/safe-browser',
    route: 'GET /admin/rbi/sessions',
    gate: 'admin_or_soc',
    cite: 'sidecar/app/admin_rbi.py:198',
  },
  {
    // W8 §5.2: Settings (Appearance: theme, locale) reads GET /api/user/preferences, require_role("console").
    path: '/settings',
    route: 'GET /api/user/preferences',
    gate: 'console',
    cite: 'sidecar/app/user_prefs.py:92',
  },
  {
    // W8C-1: inbox is require_role("console"), rows scoped per role on the server.
    path: '/alerts',
    route: 'GET /admin/notifications/inbox',
    gate: 'console',
    cite: 'sidecar/app/notifications/routes.py:43',
  },
  {
    path: '/health',
    route: 'GET /api/dashboard/system-health',
    gate: 'get_admin_identity',
    cite: 'sidecar/app/metrics_api.py:2347',
  },
]

/** Review table: pages the r2 UI offered that the API still refuses with 403. */
const SOC_MUST_NOT_OFFER = [
  '/admin-changes',
  '/investigate/unapproved-apps',
  '/reports',
  '/reports/audit-evidence',
  '/rules',
  '/sector-packs',
  '/protect/readable-rules',
  '/access-requests',
  '/directory',
  '/ai/tools',
  '/ai/rules',
  '/ai/proof',
  '/advanced/runbooks',
  // W4-R R4 P2: shell pages whose APIs are auditor/admin only.
  '/about-edition',
  // W4-TASKS: Tasks API require_role("auditor") (tasks/routes.py) — not soc.
  '/tasks',
]

const SOC_SHELL_ALWAYS = ['/', '/health', '/views']

/** Path → shellSurfaceAccess key for auditor-gated shell pages. */
const SOC_SHELL_PAGE_KEYS = {
  '/alerts': 'alerts',
  '/settings': 'settings',
  '/about-edition': 'aboutEdition',
  '/health': 'health',
}

describe('soc_analyst UI honesty (W4-R R3)', () => {
  const soc = accessFor(['soc_analyst'])
  const auditor = accessFor(['auditor'])
  const admin = accessFor(['admin'])

  it('keeps auditor and admin nav snapshots unchanged', () => {
    expect(navPaths(auditor)).toEqual(AUDITOR_NAV_SNAPSHOT)
    expect(navPaths(admin)).toEqual(ADMIN_NAV_SNAPSHOT)
  })

  it('offers soc only investigate surfaces + health (+ overview), each mapped to a soc-admitting server gate', () => {
    const paths = navPaths(soc)
    const allowed = new Set([...SOC_SHELL_ALWAYS, ...SOC_NAV_SERVER.map((r) => r.path)])
    for (const path of paths) {
      expect(allowed.has(path), `unexpected soc nav offer: ${path}`).toBe(true)
    }
    for (const row of SOC_NAV_SERVER) {
      expect(paths, `missing soc surface ${row.path} (${row.cite})`).toContain(row.path)
      expect(
        ['soc_reader', 'activity_read', 'admin_or_soc', 'get_admin_identity', 'console'].includes(row.gate),
      ).toBe(true)
      expect(row.cite).toMatch(/^sidecar\/app\/.+:\d+$/)
    }
    for (const path of SOC_MUST_NOT_OFFER) {
      expect(paths, `soc must not see ${path}`).not.toContain(path)
    }
  })

  it('Overview: soc panels map to admitting gates; auditor-only panels stay off', () => {
    const panels = overviewPanelAccess(soc)
    const offered = Object.entries(panels)
      .filter(([, on]) => on)
      .map(([id]) => id)
      .sort()
    for (const id of offered) {
      const row = OVERVIEW_PANEL_SERVER[id]
      expect(row, `offered panel ${id} missing server cite`).toBeTruthy()
      expect(
        row.admitsSoc,
        `panel ${id} offered but server ${row.cite} does not admit soc`,
      ).toBe(true)
    }
    // Explicit refusals from the review / auditor-gated dashboard APIs.
    expect(panels.healthDetails).toBe(false) // metrics_api.py:1417 auditor
    expect(panels.verdictCounts).toBe(false) // metrics_api.py:366 auditor
    expect(panels.trafficSummary).toBe(false) // metrics_api.py:1133 auditor
    expect(panels.topBlocked).toBe(false) // metrics_api.py:1000 auditor
    expect(panels.appeals).toBe(false) // admin_appeals.py:57 appeals_read
    expect(panels.license).toBe(false) // licensing/routes.py:51 auditor
    expect(panels.inbox).toBe(true) // notifications/routes.py:43 console, scoped (W8C-1)
    expect(panels.latestBlocks).toBe(true) // metrics_api.py:755 activity_read
    expect(panels.systemHealth).toBe(true) // metrics_api.py:2347 get_admin_identity
  })

  it('labels a soc session as SOC analyst, not auditor', () => {
    expect(roleLabelKey(soc)).toBe('shell.roleSocAnalyst')
    expect(roleLabelKey(auditor)).toBe('shell.roleAuditor')
  })

  it('canAuditRead stays auditor-class (not soc)', () => {
    expect(soc.canAuditRead).toBe(false)
    expect(soc.isSocAnalyst).toBe(true)
    expect(auditor.canAuditRead).toBe(true)
    expect(admin.canAuditRead).toBe(true)
  })
})

describe('soc_analyst shell honesty (W4-R R4 P2/P3)', () => {
  const soc = accessFor(['soc_analyst'])
  const auditor = accessFor(['auditor'])
  const policyEditor = accessFor(['policy_editor'])
  const shell = shellSurfaceAccess(soc)
  const paths = navPaths(soc)

  it.each([
    ['/alerts', 'alerts'],
    ['/settings', 'settings'],
    ['/about-edition', 'aboutEdition'],
    ['/health', 'health'],
  ])('page %s offered iff shellSurfaceAccess.%s matches server admitsSoc', (path, key) => {
    const meta = SHELL_SURFACE_SERVER[key]
    expect(meta, `missing server cite for ${key}`).toBeTruthy()
    expect(shell[key], `shell access ${key}`).toBe(meta.admitsSoc)
    expect(paths.includes(path), `nav offer ${path} (server ${meta.cite})`).toBe(meta.admitsSoc)
    expect(SOC_SHELL_PAGE_KEYS[path]).toBe(key)
  })

  it('panel notificationBell offered iff server admits soc', () => {
    const meta = SHELL_SURFACE_SERVER.notificationBell
    expect(shell.notificationBell).toBe(meta.admitsSoc)
    expect(meta.cite).toBe('sidecar/app/notifications/routes.py:43')
    expect(meta.admitsSoc).toBe(true)
  })

  it('panel healthSelfTest offered iff server admits soc', () => {
    const meta = SHELL_SURFACE_SERVER.healthSelfTest
    expect(shell.healthSelfTest).toBe(meta.admitsSoc)
    expect(meta.cite).toBe('sidecar/app/selftest/routes.py:22')
    expect(meta.admitsSoc).toBe(false)
  })

  it('panel healthAuditTrail offered iff server admits soc', () => {
    const meta = SHELL_SURFACE_SERVER.healthAuditTrail
    expect(shell.healthAuditTrail).toBe(meta.admitsSoc)
    expect(meta.cite).toBe('sidecar/app/admin.py:1340')
    expect(meta.admitsSoc).toBe(false)
  })

  it('panel overviewAbout offered iff server admits soc', () => {
    const meta = SHELL_SURFACE_SERVER.overviewAbout
    expect(shell.overviewAbout).toBe(meta.admitsSoc)
    expect(meta.cite).toBe('sidecar/app/licensing/routes.py:356')
    expect(meta.admitsSoc).toBe(false)
  })

  it('panel preferences (theme / appearance) offered iff server admits soc', () => {
    // user_prefs.py:92 get_preferences is require_role("console") (W8 spec §5.2): soc_analyst reads
    // and saves its own theme and locale.
    for (const meta of [SHELL_SURFACE_SERVER.preferences, SHELL_SURFACE_SERVER.settings, OVERVIEW_PANEL_SERVER.preferences]) {
      expect(meta).toMatchObject({ route: 'GET /api/user/preferences', gate: 'console', cite: 'sidecar/app/user_prefs.py:92', admitsSoc: true })
    }
    expect(shell.preferences).toBe(SHELL_SURFACE_SERVER.preferences.admitsSoc)
    expect(shell.settings).toBe(true)
    expect(overviewPanelAccess(soc).preferences).toBe(true)
    expect(overviewPanelAccess(accessFor(['helpdesk'])).preferences).toBe(true)
    expect(shellSurfaceAccess(accessFor(['helpdesk'])).preferences).toBe(true)
    expect(shellSurfaceAccess(accessFor(['viewer'])).preferences).toBe(false)
  })

  it('auditor and policy_editor still receive auditor-gated shell pages', () => {
    expect(shellSurfaceAccess(auditor).alerts).toBe(true)
    expect(shellSurfaceAccess(auditor).settings).toBe(true)
    expect(shellSurfaceAccess(policyEditor).alerts).toBe(true)
    expect(shellSurfaceAccess(policyEditor).settings).toBe(true)
    expect(navPaths(auditor)).toContain('/alerts')
    expect(navPaths(auditor)).toContain('/settings')
    expect(navPaths(accessFor(['policy_editor']))).toContain('/alerts')
    expect(navPaths(accessFor(['policy_editor']))).toContain('/settings')
  })
})
