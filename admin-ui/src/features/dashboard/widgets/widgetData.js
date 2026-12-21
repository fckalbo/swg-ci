import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/**
 * The read behind each widget after Add (registry.js `route`, the server checks its own gate).
 * Query keys are by route + params, never by widget id (spec §8), so two widgets on one read share it.
 *
 * - trend.traffic / trend.ai read the W8C-3 named charts (`/api/dashboard/trends/{chart}`), which
 *   carry their own role gate; the 24 h range is the default.
 * - gauge.licence is not polled: `GET /admin/license/status` refreshes the licence on every call.
 */
export const WIDGET_READS = {
  'kpi.requests': { url: '/api/dashboard/verdict-counts', params: { hours: 24 }, source: 'database' },
  'trend.traffic': { url: '/api/dashboard/trends/traffic', params: { range: '24h' }, source: 'database' },
  'trend.ai': { url: '/api/dashboard/trends/ai_checked', params: { range: '24h' }, source: 'prometheus' },
  'top.blockedSites': { url: '/api/dashboard/top-blocked-domains', params: { hours: 24, limit: 6 }, source: 'database' },
  'gauge.fleet': { url: '/admin/endpoints', params: { status: 'live', limit: 1 }, source: 'database' },
  'gauge.licence': { url: '/admin/license/status', params: null, source: 'licence', poll: false },
  'dlp.flags': { url: '/api/v1/admin/dlp/stats', params: { hours: 24 }, source: 'database' },
  'certs.expiry': { url: '/admin/certificates/status', params: null, source: 'probe' },
  'rbi.sessions': { url: '/admin/rbi/sessions', params: null, source: 'database' },
  'cases.open': { url: '/api/v1/cases', params: { status: 'open' }, source: 'database' },
  'appeals.pending': { url: '/admin/appeals', params: { status: 'pending', limit: 50 }, source: 'database' },
  // Pseudonym codes only (R12/R21); by=blocks is the only measured ranking.
  'top.users': { url: '/api/dashboard/top-subjects', params: { by: 'blocks', kind: 'user', range: '24h', limit: 5 }, source: 'database' },
  'system.resources': { url: '/api/dashboard/disk-usage', params: null, source: 'probe' },
  // Carried role-view tiles (carriedTiles.js): the same read the tile used, at the real route.
  'errors.runtime': { url: '/api/dashboard/runtime-errors', params: null, source: 'prometheus' },
  'probe.latency': { url: '/api/dashboard/system-health', params: null, source: 'probe' },
  'dns.status': { url: '/api/v1/admin/dns/status', params: null, source: 'probe' },
  'siem.export': { url: '/admin/integrations/log-export', params: null, source: 'database' },
  'services.detail': { url: '/api/dashboard/health-details', params: null, source: 'probe' },
  'system.version': { url: '/admin/about', params: null, source: 'probe' },
  'backups.list': { url: '/api/backups', params: null, source: 'database' },
  'audit.changes': { url: '/admin/audit', params: { limit: 50 }, source: 'database' },
  'audit.evidence': { url: '/admin/audit/verify', params: null, source: 'database' },
  'admins.roles': { url: '/admin/users', params: { page: 1, page_size: 50 }, source: 'database' },
  'health.system': { url: '/api/dashboard/system-health', params: null, source: 'probe' },
  'health.directory': { url: '/admin/directory/sync-status', params: null, source: 'probe' },
  'health.rbi': { url: '/admin/rbi/status', params: null, source: 'probe' },
}

const POLL_MS = 60_000

/** @param {{ url: string, params: Record<string, unknown> | null }} read */
export function readKey(read) {
  return ['dash', read.url, read.params || {}]
}

/**
 * @param {keyof typeof WIDGET_READS} id
 * @param {{ enabled?: boolean }} [opts]
 */
export function useWidgetRead(id, { enabled = true } = {}) {
  const read = WIDGET_READS[id]
  return useQuery({
    queryKey: read ? readKey(read) : ['dash', 'none', id],
    queryFn: async () => (await api.get(read.url, read.params ? { params: read.params } : undefined)).data,
    enabled: Boolean(read) && enabled,
    refetchInterval: read?.poll === false ? false : POLL_MS,
    refetchOnWindowFocus: read?.poll !== false,
    retry: false,
  })
}

/**
 * What a failed read means for the person (the server's answer, never a guess).
 * @param {any} error
 * @returns {'forbidden' | 'licence' | 'module_off' | 'range' | 'error'}
 */
export function errorKind(error) {
  const status = error?.response?.status
  if (status === 403) {
    const detail = JSON.stringify(error?.response?.data?.detail ?? '')
    return /licen[cs]e|feature/i.test(detail) ? 'licence' : 'forbidden'
  }
  if (status === 402) return 'licence'
  if (status === 409) return 'module_off'
  if (status === 422 && error?.response?.data?.detail?.code === 'range_unavailable') return 'range'
  return 'error'
}
