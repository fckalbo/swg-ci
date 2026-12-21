import { gatewaySyncState } from '@/app/gatewaySync.js'
import { auditVerifyOk } from '@/features/audit/auditVerify.js'
import { diskUsageView } from '@/features/system/lib/diskUsageView.js'

/**
 * Turn a raw API payload into a short display value for a tile.
 * Returns null when the payload does not contain a measured number.
 *
 * @param {string} tileId
 * @param {unknown} data
 * @param {(key: string, opts?: Record<string, unknown>) => string} t
 * @param {{ layout?: string | null }} [opts]
 * @returns {string | null}
 */
export function formatTileValue(tileId, data, t, opts = {}) {
  if (data == null || typeof data !== 'object') return null
  const d = /** @type {Record<string, any>} */ (data)

  if (tileId === 'noc.gateways' || tileId === 'systems.services') {
    // Same edition-aware n-of-m as the Bell / GatewaySyncStatus (never a fixed 3).
    const state = gatewaySyncState(d.components, { layout: opts.layout })
    if (!state.total) return null
    return t('tileValue.gatewaysUp', { up: state.up, total: state.total })
  }

  if (tileId === 'noc.latency') {
    const components = Array.isArray(d.components) ? d.components : []
    const samples = components
      .map((c) => Number(c?.latency_ms))
      .filter((n) => Number.isFinite(n) && n >= 0)
    if (!samples.length) return null
    const avg = samples.reduce((a, b) => a + b, 0) / samples.length
    return t('tileValue.latencyMs', { ms: Math.round(avg) })
  }

  if (tileId === 'noc.traffic') {
    const total = d.total_requests
    if (total == null) return null
    return t('tileValue.requests', { count: Number(total) })
  }

  if (tileId === 'noc.errors') {
    const unhandled = d.swg_unhandled_errors_total
    let sum = 0
    if (unhandled && typeof unhandled === 'object') {
      for (const v of Object.values(unhandled)) sum += Number(v) || 0
    }
    sum += Number(d.swg_redis_errors_total) || 0
    sum += Number(d.swg_triton_timeout_total) || 0
    sum += Number(d.swg_rbi_unreachable_total) || 0
    return t('tileValue.errors', { count: sum })
  }

  if (tileId === 'noc.sessions') {
    if (d.available === false) return t('tileValue.rbiUnavailable')
    const active = d.active_sessions ?? d.active
    const max = d.max_sessions ?? d.capacity
    if (active == null) return null
    if (max != null) return t('tileValue.rbiSessions', { active: Number(active), max: Number(max) })
    return t('tileValue.rbiActive', { active: Number(active) })
  }

  if (tileId === 'noc.dns') {
    if (d.status) return String(d.status)
    if (d.reachable === true) return t('tileValue.reachable')
    if (d.reachable === false) return t('tileValue.unreachable')
    return null
  }

  if (tileId === 'noc.directory' || tileId === 'systems.directory') {
    // GET /admin/directory/sync-status returns last_sync (admin_directory_users.py:355).
    if (d.last_sync) {
      return t('tileValue.lastSync', { when: String(d.last_sync) })
    }
    if (d.in_progress === true) return t('tileValue.syncInProgress')
    if (d.sso_enabled === false) return t('tileValue.directorySsoOff')
    return null
  }

  if (tileId === 'noc.siem' || tileId === 'soc.siem' || tileId === 'systems.siem') {
    if (d.enabled === true) return t('tileValue.siemOn')
    if (d.enabled === false) return t('tileValue.siemOff')
    if (d.destination || d.url) return t('tileValue.siemConfigured')
    return null
  }

  if (tileId === 'noc.cert' || tileId === 'systems.cert') {
    const days = d.leaf?.days_left ?? d.days_left ?? d.leaf_valid_days
    if (days == null) return null
    return t('tileValue.certDays', { days: Number(days) })
  }

  if (tileId === 'noc.alerts' || tileId === 'soc.alerts') {
    // inbox.py:551-555 — counts is {severity: n} for state=open (scoped to the role); Bell sums all severities.
    // available:false = the inbox store could not be read: say so, never "0 open".
    if (d.available === false) return t('tileValue.unreachable')
    const counts = d.counts && typeof d.counts === 'object' ? d.counts : {}
    const open = Object.values(counts).reduce((a, b) => a + Number(b || 0), 0)
    const critical = Number(counts.critical || 0)
    if (critical > 0) return t('tileValue.alertsCritical', { count: critical })
    return t('tileValue.alertsOpen', { count: open })
  }

  if (tileId === 'soc.cases') {
    const items = Array.isArray(d.items) ? d.items : Array.isArray(d.cases) ? d.cases : null
    const n = items ? items.length : Number(d.count ?? d.total)
    if (!Number.isFinite(n)) return null
    return t('tileValue.cases', { count: n })
  }

  if (tileId === 'manager.cases') {
    // "Open cases" — count only status=open (API may already filter via ?status=open).
    const items = Array.isArray(d.items) ? d.items : Array.isArray(d.cases) ? d.cases : []
    const open = items.filter((c) => String(c?.status || '').toLowerCase() === 'open')
    const n = open.length
    return t('tileValue.cases', { count: n })
  }

  if (tileId === 'soc.dlp') {
    // dlp_events.py:703 — violations_intercepted (not total_events).
    const flags = d.violations_intercepted
    if (flags == null) return null
    return t('tileValue.dlpFlags', { count: Number(flags) })
  }

  if (tileId === 'soc.blocks') {
    const items = d.items || d.rows || []
    return t('tileValue.recentBlocks', { count: Array.isArray(items) ? items.length : 0 })
  }

  if (tileId === 'systems.details') {
    const keys = Object.keys(d).filter((k) => d[k] && typeof d[k] === 'object')
    if (!keys.length) return null
    const unhealthy = keys.filter((k) => d[k]?.healthy === false).length
    return t('tileValue.servicesDetail', { unhealthy, total: keys.length })
  }

  if (tileId === 'systems.about') {
    const ver = d.version || d.appliance_version || d.release
    if (!ver) return null
    return t('tileValue.version', { version: String(ver) })
  }

  if (tileId === 'systems.backups') {
    const list = d.backups || d.items || []
    if (!Array.isArray(list)) return null
    return t('tileValue.backups', { count: list.length })
  }

  if (tileId === 'auditor.adminChanges') {
    const list = d.entries || d.items || d.audit || []
    if (Array.isArray(list)) return t('tileValue.adminChanges', { count: list.length })
    if (d.total != null) return t('tileValue.adminChanges', { count: Number(d.total) })
    return null
  }

  if (tileId === 'auditor.roles') {
    const users = d.users || []
    const total = d.total_count ?? (Array.isArray(users) ? users.length : null)
    if (total == null) return null
    return t('tileValue.consoleUsers', { count: Number(total) })
  }

  if (tileId === 'auditor.evidence') {
    // W6-R: same status-aware rule as Admin Changes; unsigned / key_missing never read "intact".
    if (typeof d.ok !== 'boolean') return null
    return auditVerifyOk(d) ? t('tileValue.auditOk') : t('tileValue.auditBroken')
  }

  if (tileId === 'technician.appeals') {
    // admin_appeals.py: {appeals, total, page, limit, total_count}; total_count counts every match, not one page.
    if (!Array.isArray(d.appeals)) return null
    const total = Number.isFinite(Number(d.total_count)) ? Number(d.total_count) : d.appeals.length
    return t('tileValue.appeals', { count: total })
  }

  if (tileId === 'soc.riskyPeople') {
    // dashboard_trends.top_subjects: items are {code, count} only (day-scoped codes, never a name).
    if (!Array.isArray(d.items)) return null
    const top = d.items[0]
    if (!top) return t('tileValue.subjectsNone')
    return t('tileValue.topSubject', { code: String(top.code), count: Number(top.count) || 0 })
  }

  if (tileId === 'systems.cpuRamDisk') {
    // Host disk report (disk_usage.py / appliance-cli diskusage); no volume or alert "unknown" is no number.
    const v = diskUsageView(d)
    if (v.unknown || v.percent == null) return null
    return t('tileValue.diskCpuRamNotMeasured', { percent: v.percent })
  }

  if (tileId === 'technician.agent') {
    // pilot/admin_routes.query_endpoints: health = tile counts over the whole live view.
    const h = d.health
    if (!h || typeof h !== 'object' || h.total == null) return null
    if (!Number(h.total)) return t('tileValue.noPcs')
    return t('tileValue.pcsOnPath', { onPath: Number(h.onPath) || 0, total: Number(h.total) })
  }

  if (tileId === 'manager.licence') {
    const seats = d.utilization?.named_seats
    if (!seats?.max) return null
    return t('tileValue.seats', { active: Number(seats.active ?? 0), max: Number(seats.max) })
  }

  if (tileId === 'manager.blocks') {
    const block = Number(d.block ?? 0)
    return t('tileValue.blocked', { count: block })
  }

  if (tileId === 'manager.topBlocked') {
    const items = d.items || []
    return t('tileValue.topBlocked', { count: Array.isArray(items) ? items.length : 0 })
  }

  return null
}
