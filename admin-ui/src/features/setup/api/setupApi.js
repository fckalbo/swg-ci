import { api } from '@/shared/lib/api.js'

/** Live enrolled endpoints registry snapshot. */
export async function listLiveEndpoints() {
  const { data } = await api.get('/admin/endpoints', { params: { status: 'live' } })
  return data
}

/** @param {{ ttl_minutes?: number, max_uses?: number }} body */
export async function createEnrollmentCode(body) {
  const { data } = await api.post('/admin/endpoints/enrollment-codes', body)
  return data
}

/** @param {Record<string, string>} [params] */
export async function listTrafficRequests(params = {}) {
  const qp = new URLSearchParams({ hours: '1', limit: '20' })
  for (const [k, v] of Object.entries(params)) {
    if (v != null && v !== '') qp.set(k, String(v))
  }
  const { data } = await api.get(`/api/dashboard/traffic-requests?${qp}`)
  return data
}

export async function fetchClassifyCanary() {
  const { data } = await api.get('/admin/classify/test-canary')
  return data
}
