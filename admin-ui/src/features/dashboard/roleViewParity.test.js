import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { protectItems } from '@/app/nav/protect.js'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { authSatisfiesGate, tilesForView, viewsForAuth } from '@/features/role-views/access.js'
import { ROLE_VIEWS } from '@/features/role-views/catalog.js'
import { fetcherForRoute } from '@/features/role-views/tileFetchers.js'
import { HEALTH_ITEMS, REGISTRY, ROLE_DEFAULTS, widgetById } from './registry.js'

/**
 * W8C-4 round 2, ruling 1 (spec §1 "Role views" row, §4 line 273): the role views fold into the role
 * default layouts, so "/" may switch to Your dashboard only when nothing a role sees today is lost.
 *
 * Every role-view tile is either CARRIED by a widget (or a health-strip item) in the default of every
 * role that sees the tile today, or RETIRED here by name with the reason. A widget may be "not
 * measured" in a role default only where that role's view shows the same gap today.
 */
const CARRIED_BY = {
  'noc.gateways': 'health.strip#gateways',
  'noc.traffic': 'trend.traffic',
  'noc.errors': 'errors.runtime',
  'noc.latency': 'probe.latency',
  'noc.sessions': 'rbi.sessions',
  'noc.dns': 'dns.status',
  'noc.directory': 'health.strip#directory',
  'noc.siem': 'siem.export',
  'noc.cert': 'certs.expiry',
  'noc.alerts': 'alerts.open',
  'soc.cases': 'cases.open',
  'soc.dlp': 'dlp.flags',
  // The tile counted the last 8 rows of a raw-identity list; top-subjects counts blocks per pseudonym (R12).
  'soc.blocks': 'top.users',
  'soc.siem': 'siem.export',
  // Was "not measured" only because the inbox refused soc_analyst; the scoped inbox is console (W8C-1).
  'soc.alerts': 'alerts.open',
  // Was "not measured": no ranked read; top-subjects (W8C-3) ranks people / PCs by blocks, codes only.
  'soc.riskyPeople': 'top.users',
  'systems.services': 'health.strip#gateways',
  'systems.details': 'services.detail',
  'systems.about': 'system.version',
  'systems.cert': 'certs.expiry',
  'systems.backups': 'backups.list',
  'systems.directory': 'health.strip#directory',
  'systems.siem': 'siem.export',
  // Was "not measured" (no CPU / RAM / disk); disk is measured (disk-usage), CPU and RAM stay "not measured" inside the widget.
  'systems.cpuRamDisk': 'system.resources',
  'auditor.adminChanges': 'audit.changes',
  'auditor.roles': 'admins.roles',
  'auditor.evidence': 'audit.evidence',
  // Was "not measured" for helpdesk; /admin/endpoints is endpoint_reader (helpdesk passes, W4-H).
  'technician.agent': 'gauge.fleet',
  // Was "not measured" for helpdesk; /admin/appeals is appeals_read (helpdesk passes, W4-H).
  'technician.appeals': 'appeals.pending',
  'manager.licence': 'gauge.licence',
  'manager.blocks': 'kpi.requests',
  'manager.topBlocked': 'top.blockedSites',
  'manager.cases': 'cases.open',
}

/** Role-view tiles that are not carried into a role default, by name, with the reason. */
const RETIRED = {
  'noc.whomToCall':
    'Placeholder for a "who started this task" feed that does not exist; the Tasks button in the top bar is where long tasks show. No number was ever shown.',
  'noc.capacitySeats':
    'Said there is no single capacity count; its two real halves are carried: named licence seats (gauge.licence) and safe-browser sessions (rbi.sessions).',
  'soc.phish':
    'Phishing status is require_role("auditor") (phish/routes.py:68); soc_analyst is refused, so no widget is offered to it (R10). The Phishing warnings page /protect/phishing is admin-only (rail nav/protect.js, route routes/protect.jsx); auditor and policy_editor may read the status API but have no page for it.',
  'soc.scan':
    'File-scan status is require_role("auditor") (scan/admin_routes.py:21); soc_analyst is refused, so no widget is offered to it (R10). The File scanning page /protect/file-scanning is admin-only (rail nav/protect.js, route routes/protect.jsx); auditor and policy_editor may read the status API but have no page for it.',
  'soc.trends':
    'Every trends/{chart} is gate auditor (dashboard_trends.CHARTS); soc_analyst is refused, so no trend widget is offered to it (R10). Roles that may read them get trend.traffic.',
  'systems.storageRetention':
    'A settings item, not a counter: retention is set and read on Settings; Trends prints the retention read from the box (trends/meta).',
  'systems.tasks': 'The Tasks place exists now as the top-bar Tasks button (features/tasks); a second copy on the dashboard adds nothing.',
  'systems.tpmEncryption': 'TPM / disk-encryption progress is per PC on the Computers page (W4-HW-d), not a dashboard counter; no read exists for a total.',
  'systems.updates': 'Version is carried (system.version); update and rollback are actions on System > Updates (superadmin), not a counter.',
  'auditor.reports': 'No report-archive index read exists; the Reports page lists the reports. No number was ever shown.',
  'auditor.policyVersions': 'No policy-version counter read exists; rule history is on the Rules page. No number was ever shown.',
  'auditor.retention': 'A settings item, not a counter (same as systems.storageRetention).',
  'technician.search': 'An action, not a tile: search is the top-bar search box. No number was ever shown.',
  'technician.whyBlocked': 'An action, not a tile: "why blocked" is answered on Activity for one person / PC. No number was ever shown.',
  'manager.coveragePct':
    'A "% of company PCs protected" cannot be measured (PCs without the agent are unknown); enrolled / on-path PCs are carried by gauge.fleet.',
  'manager.weeklyTrends': 'No weekly roll-up read exists; the same traffic chart is carried (trend.traffic) and the Trends page offers 7 d / 30 d.',
}

const ALL_TILES = Object.values(ROLE_VIEWS).flatMap((v) => v.tiles)
const ROLES = REGISTRY.roleOrder

function authFor(role) {
  return { ...roleFlagsFromRoles([role]), roles: [role], hydrated: true }
}

/**
 * Carried tiles that are deliberately not in their role default (CTO ruling W8 PARITY, option A).
 * The tile stays carried (CARRIED_BY) and its widget stays in the role's catalog. Exactly one id,
 * pinned below.
 */
const NOT_IN_DEFAULT = {
  'technician.appeals':
    'W10 A12 / plan §4.10 item 3: helpdesk default does not need appeals.pending; the tile stays in the helpdesk catalog',
}

function defaultIds(role) {
  return (ROLE_DEFAULTS[role] || []).map(([id]) => id)
}

describe('role views fold into the role defaults (no tile lost)', () => {
  it('names every role-view tile exactly once: carried or retired with a reason', () => {
    expect(ALL_TILES.length).toBe(49)
    for (const tile of ALL_TILES) {
      const carried = tile.id in CARRIED_BY
      const retired = tile.id in RETIRED
      expect(carried !== retired, `${tile.id}: carried=${carried} retired=${retired}`).toBe(true)
      if (retired) expect(RETIRED[tile.id].length, tile.id).toBeGreaterThan(40)
    }
    for (const id of [...Object.keys(CARRIED_BY), ...Object.keys(RETIRED)]) {
      expect(ALL_TILES.some((t) => t.id === id), `${id} is not a role-view tile`).toBe(true)
    }
  })

  for (const role of ['superadmin', 'admin', 'soc_analyst', 'auditor', 'policy_editor', 'helpdesk']) {
    it(`${role}: every tile its role views show today is in its role default`, () => {
      expect(ROLES).toContain(role)
      const auth = authFor(role)
      const ids = defaultIds(role)
      const missing = []
      for (const view of viewsForAuth(auth)) {
        for (const tile of tilesForView(auth, view)) {
          if (tile.id in RETIRED) continue
          if (tile.id in NOT_IN_DEFAULT) continue
          const target = CARRIED_BY[tile.id]
          if (target.startsWith('health.strip#')) {
            const item = HEALTH_ITEMS.find((h) => h.id === target.slice('health.strip#'.length))
            const ok = ids.includes('health.strip') && item && !item.notMeasured && authSatisfiesGate(auth, item.gate)
            if (!ok) missing.push(`${view}/${tile.id} -> ${target}`)
            continue
          }
          const w = widgetById(target)
          if (!w || !ids.includes(target)) {
            missing.push(`${view}/${tile.id} -> ${target}`)
            continue
          }
          // A measured tile may not become a "not measured" widget.
          if (!tile.notMeasured) expect(w.notMeasured, `${tile.id} -> ${target}`).toBeFalsy()
        }
      }
      expect(missing).toEqual([])
    })
  }

  it('keeps a "not measured" widget in a role default only where that role view shows the same gap', () => {
    for (const role of ROLES) {
      const auth = authFor(role)
      const nmTargets = new Set(
        viewsForAuth(auth)
          .flatMap((v) => tilesForView(auth, v))
          .filter((t) => t.notMeasured && t.id in CARRIED_BY)
          .map((t) => CARRIED_BY[t.id]),
      )
      for (const id of defaultIds(role)) {
        const w = widgetById(id)
        expect(w, `${role}: ${id}`).toBeTruthy()
        if (w.notMeasured) {
          expect(nmTargets.has(id), `${role}: ${id} is not measured and no view of this role shows that gap`).toBe(true)
          expect(REGISTRY.roleDefaultGaps[role] || []).toContain(id)
        }
      }
    }
  })

  it('NOT_IN_DEFAULT is exactly technician.appeals: still carried, not retired, out of the helpdesk default', () => {
    expect(Object.keys(NOT_IN_DEFAULT)).toEqual(['technician.appeals'])
    expect(NOT_IN_DEFAULT['technician.appeals'].length).toBeGreaterThan(40)
    expect(CARRIED_BY['technician.appeals']).toBe('appeals.pending')
    expect('technician.appeals' in RETIRED).toBe(false)
    expect(widgetById('appeals.pending')).toBeTruthy()
    expect(defaultIds('helpdesk')).not.toContain('appeals.pending')
    expect(ALL_TILES.some((t) => t.id === 'technician.appeals')).toBe(true)
  })

  it('helpdesk default is the three D10 places: PC fleet, open alerts, health (CTO ruling W8 PARITY)', () => {
    expect(defaultIds('helpdesk')).toEqual(['gauge.fleet', 'alerts.open', 'health.strip'])
  })

  it('stays within the layout limit for every role default', () => {
    for (const role of ROLES) expect(defaultIds(role).length).toBeLessThanOrEqual(REGISTRY.limits.maxWidgetsPerDashboard)
  })

  it('keeps the NOC view a wallboard (its own route /wallboard, whatever "/" shows)', () => {
    expect(ROLE_VIEWS.noc.wallboard).toBe(true)
  })
})

const SIDECAR_APP = join(dirname(fileURLToPath(import.meta.url)), '../../../../sidecar/app')
const GATE_CITE = /require_role\("(\w+)"\) \(([\w/]+\.py):(\d+)\)/g

describe('RETIRED reasons say true things (W8C-4 round 4, review P3)', () => {
  it('every require_role("x") (file.py:N) cite in a reason is the gate on that line of the sidecar', () => {
    let seen = 0
    for (const [id, reason] of Object.entries(RETIRED)) {
      for (const m of reason.matchAll(GATE_CITE)) {
        const [, role, file, line] = m
        const text = readFileSync(join(SIDECAR_APP, file), 'utf8').split('\n')[Number(line) - 1] || ''
        expect(text, `${id}: ${file}:${line}`).toContain(`require_role("${role}")`)
        seen += 1
      }
    }
    // soc.phish and soc.scan each cite the status route's gate by line.
    for (const id of ['soc.phish', 'soc.scan']) expect(RETIRED[id], id).toMatch(GATE_CITE)
    expect(seen).toBeGreaterThanOrEqual(2)
  })

  it('soc.phish / soc.scan name the page gate the rail really uses (admin), not the API reader roles', () => {
    const PAGES = { 'soc.phish': '/protect/phishing', 'soc.scan': '/protect/file-scanning' }
    for (const [id, path] of Object.entries(PAGES)) {
      const nav = protectItems.find((i) => i.to === path)
      expect(nav, path).toBeTruthy()
      const railRoles = ROLES.filter((role) => nav.visible(authFor(role)))
      expect(railRoles, path).toEqual(['superadmin', 'admin'])
      const reason = RETIRED[id]
      expect(reason, id).toContain(path)
      expect(reason, id).toMatch(/admin-only/)
      // auditor and policy_editor read the status API but have no page: the reason must not promise one.
      expect(reason, id).not.toMatch(/for the roles that may read it/)
    }
  })
})

describe('a carried tile is measured on /views wherever its widget is measured (W8C-4 round 4, review P3)', () => {
  it('no carried tile is "not measured" on /views while the dashboard widget it maps to is measured', () => {
    const gaps = []
    for (const [tileId, target] of Object.entries(CARRIED_BY)) {
      if (target.startsWith('health.strip#')) continue
      const w = widgetById(target)
      if (!w || w.notMeasured) continue
      const tile = ALL_TILES.find((t) => t.id === tileId)
      if (tile.notMeasured || !tile.api || !fetcherForRoute(tile.api.route)) gaps.push(`${tileId} -> ${target}`)
    }
    expect(gaps).toEqual([])
  })

  // Literal: the route and gate each formerly-gap tile now reads; the same read as its dashboard widget.
  const NOW_MEASURED = {
    'soc.riskyPeople': { widget: 'top.users', route: 'GET /api/dashboard/top-subjects', gate: 'soc_reader', role: 'soc_analyst', view: 'soc' },
    'systems.cpuRamDisk': { widget: 'system.resources', route: 'GET /api/dashboard/disk-usage', gate: 'auditor', role: 'admin', view: 'systems' },
    'technician.agent': { widget: 'gauge.fleet', route: 'GET /admin/endpoints', gate: 'endpoint_reader', role: 'helpdesk', view: 'technician' },
    'technician.appeals': { widget: 'appeals.pending', route: 'GET /admin/appeals', gate: 'appeals_read', role: 'helpdesk', view: 'technician' },
  }

  for (const [tileId, want] of Object.entries(NOW_MEASURED)) {
    it(`${tileId}: reads ${want.route} at gate ${want.gate}, like ${want.widget}, and ${want.role} sees it measured`, () => {
      const tile = ALL_TILES.find((t) => t.id === tileId)
      expect(tile.notMeasured).toBeUndefined()
      expect(tile.api).toMatchObject({ route: want.route, gate: want.gate })
      expect(tile.api.cite).toMatch(/^sidecar\/app\/.+\.py:\d+$/)
      const w = widgetById(want.widget)
      expect(w.route).toBe(want.route)
      expect(w.gate).toBe(want.gate)
      expect(fetcherForRoute(want.route)).toBeTypeOf('function')
      const shown = tilesForView(authFor(want.role), want.view).find((t) => t.id === tileId)
      expect(shown, `${want.role} / ${want.view}`).toBeTruthy()
      expect(shown.notMeasured).toBeUndefined()
    })
  }
})
