import { api } from '@/shared/lib/api.js'

const MOCK_PAYLOADS = {
  '/api/user/preferences': { preferences: { dashboard_refresh_sec: 30 } },
  '/api/dashboard/system-health': {
    components: [
      { id: 'haproxy', status: 'healthy' },
      { id: 'envoy_a', status: 'healthy' },
      { id: 'envoy_b', status: 'healthy' },
    ],
  },
  '/api/dashboard/health-details': {
    'sidecar-a': { healthy: true },
    triton: { healthy: true },
  },
  '/api/dashboard/verdict-counts': { allow: 1200, block: 42, rbi: 8 },
  '/api/dashboard/traffic-summary': {
    total_requests: 1250,
    requests_per_hour: [
      { hour: '2026-11-09T08:00:00Z', count: 40 },
      { hour: '2026-11-09T09:00:00Z', count: 80 },
      { hour: '2026-11-09T10:00:00Z', count: 55 },
    ],
  },
  '/api/dashboard/top-blocked-domains': {
    items: [
      { domain: 'example-blocked.test', count: 12 },
      { domain: 'other.test', count: 4 },
    ],
  },
  '/api/dashboard/traffic-requests': {
    items: [{ host: 'blocked.example', user_id: 'sam', verdict: 'block', timestamp: Date.now() }],
  },
  '/admin/certificates/status': {
    leaf: { days_left: 9 },
    ca: { days_left: 800 },
  },
  '/admin/certificates/trust-summary': {
    endpoints: { current: 42, stale: 2, unknown: 0, total: 44 },
  },
  '/admin/notifications/inbox': { counts: { warning: 1 } },
  '/admin/license/status': { utilization: { named_seats: { active: 12, max: 50 } } },
  '/admin/appeals': { appeals: [{ appeal_id: 'dev-1' }] },
}

function pathKey(config) {
  const url = String(config.url || '')
  const base = String(config.baseURL || '').replace(/\/$/, '')
  const full = url.startsWith('http') ? new URL(url).pathname : url.startsWith('/') ? url : `${base}/${url}`
  return full.replace(/\?.*$/, '')
}

/** DEV-only: short-circuit overview HTTP calls for screenshots without a live sidecar. */
export function installOverviewDevMocks() {
  if (typeof window === 'undefined' || window.__overviewDevMocksInstalled) return
  window.__overviewDevMocksInstalled = true

  api.interceptors.request.use((config) => {
    const key = pathKey(config)
    const body = MOCK_PAYLOADS[key]
    if (body) {
      config.adapter = () =>
        Promise.resolve({
          data: body,
          status: 200,
          statusText: 'OK',
          headers: {},
          config,
        })
    }
    return config
  })
}
