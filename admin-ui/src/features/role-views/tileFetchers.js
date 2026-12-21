import { api } from '@/shared/lib/api.js'
import {
  getAppeals,
  getDirectorySyncStatus,
  getDlpStats,
  getDnsBlockStatus,
  getLicenseStatus,
  getNotificationInbox,
  getRbiStatus,
} from '@/shared/lib/adminApi.js'

/**
 * Fetchers keyed by catalog ``api.route`` string.
 * Only GET helpers used by role-view tiles.
 */
export const TILE_FETCHERS = {
  'GET /api/dashboard/system-health': async () => (await api.get('/api/dashboard/system-health')).data,
  'GET /api/dashboard/traffic-summary': async () =>
    (await api.get('/api/dashboard/traffic-summary', { params: { hours: 24 } })).data,
  'GET /api/dashboard/runtime-errors': async () => (await api.get('/api/dashboard/runtime-errors')).data,
  'GET /api/dashboard/health-details': async () => (await api.get('/api/dashboard/health-details')).data,
  'GET /api/dashboard/verdict-counts': async () =>
    (await api.get('/api/dashboard/verdict-counts', { params: { hours: 168 } })).data,
  'GET /api/dashboard/top-blocked-domains': async () =>
    (await api.get('/api/dashboard/top-blocked-domains', { params: { hours: 168, limit: 8 } })).data,
  'GET /api/dashboard/traffic-requests': async () => {
    const params = new URLSearchParams({ limit: '8', offset: '0', verdict: 'block' })
    return (await api.get(`/api/dashboard/traffic-requests?${params}`)).data
  },
  'GET /admin/rbi/status': () => getRbiStatus(),
  'GET /api/v1/admin/dns/status': () => getDnsBlockStatus(),
  'GET /admin/directory/sync-status': () => getDirectorySyncStatus(),
  'GET /admin/integrations/log-export': async () => (await api.get('/admin/integrations/log-export')).data,
  'GET /admin/certificates/status': async () => (await api.get('/admin/certificates/status')).data,
  'GET /admin/notifications/inbox': () => getNotificationInbox('open,acknowledged'),
  'GET /api/v1/cases': async () => (await api.get('/api/v1/cases')).data,
  'GET /api/v1/cases?status=open': async () =>
    (await api.get('/api/v1/cases', { params: { status: 'open' } })).data,
  'GET /api/v1/admin/dlp/stats': () => getDlpStats(24),
  'GET /admin/about': async () => (await api.get('/admin/about')).data,
  'GET /api/backups': async () => (await api.get('/api/backups')).data,
  'GET /admin/audit': async () => (await api.get('/admin/audit', { params: { limit: 50 } })).data,
  'GET /admin/audit/verify': async () => (await api.get('/admin/audit/verify')).data,
  'GET /admin/users': async () => (await api.get('/admin/users', { params: { page: 1, page_size: 50 } })).data,
  'GET /admin/appeals': () => getAppeals({ status: 'pending', limit: 50 }),
  // Same reads as the dashboard widgets top.users / system.resources / gauge.fleet (dashboard/widgets/widgetData.js).
  'GET /api/dashboard/top-subjects': async () =>
    (await api.get('/api/dashboard/top-subjects', { params: { by: 'blocks', kind: 'user', range: '24h', limit: 5 } })).data,
  'GET /api/dashboard/disk-usage': async () => (await api.get('/api/dashboard/disk-usage')).data,
  'GET /admin/endpoints': async () => (await api.get('/admin/endpoints', { params: { status: 'live', limit: 1 } })).data,
  'GET /admin/license/status': () => getLicenseStatus(),
}

/** @param {string} route */
export function fetcherForRoute(route) {
  return TILE_FETCHERS[route] || null
}
