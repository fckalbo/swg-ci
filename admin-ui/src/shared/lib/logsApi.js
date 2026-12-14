import { api } from './api.js'

/** @returns {Promise<string[]>} Loki service ids available for querying. */
export async function getLogServices() {
  const { data } = await api.get('/api/logs/services')
  return data?.services ?? []
}

/**
 * @param {{ service: string, search?: string, minutes?: number, limit?: number, direction?: string, cursor?: string, errorsOnly?: boolean }} params
 */
export async function queryLogs(params) {
  const { service, search, minutes, limit, direction, cursor, errorsOnly } = params
  const { data } = await api.get('/api/logs/query', {
    params: {
      service,
      search: search || undefined,
      minutes,
      limit,
      direction: direction || 'backward',
      cursor: cursor || undefined,
      errors_only: errorsOnly ? true : undefined,
    },
  })
  return data
}

/**
 * @param {{ service: string, search?: string, minutes?: number, direction?: string }} params
 * @returns {Promise<{ truncated: boolean, filename: string }>}
 */
export async function downloadLogsExport(params) {
  const res = await api.get('/api/logs/export', {
    params: {
      service: params.service,
      search: params.search || undefined,
      minutes: params.minutes,
      direction: params.direction || 'backward',
    },
    responseType: 'blob',
    timeout: 120_000,
  })
  const truncated = String(res.headers['x-export-truncated'] || '').toLowerCase() === 'true'
  let filename = 'logs-export.csv'
  const cd = res.headers['content-disposition']
  if (cd && cd.includes('filename=')) {
    const m = cd.match(/filename="?([^";]+)"?/i)
    if (m?.[1]) filename = m[1]
  }
  const blob = res.data
  const url = URL.createObjectURL(blob)
  try {
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.rel = 'noopener'
    document.body.appendChild(a)
    a.click()
    a.remove()
  } finally {
    URL.revokeObjectURL(url)
  }
  return { truncated, filename }
}

/**
 * @param {{ service: string, start_time: string, end_time: string, filters?: object, note?: string }} body
 */
export async function acknowledgeLogs(body) {
  const { data } = await api.post('/api/logs/acknowledge', body)
  return data
}

/**
 * @param {{ service: string, minutes?: number }} params
 */
export async function getLogAcknowledgments(params) {
  const { data } = await api.get('/api/logs/acknowledgments', { params })
  return data?.acknowledgments ?? []
}

/**
 * @param {{ service: string, start_time: string, end_time: string }} body
 */
export async function deleteLogsRange(body) {
  const { data } = await api.post('/api/logs/delete', body)
  return data
}

/** @returns {Promise<{ ready: boolean, process_resident_memory_bytes?: number, container_memory_bytes?: number, mem_limit_bytes?: number }>} */
export async function getLokiStats() {
  const { data } = await api.get('/api/logs/loki/stats')
  return data
}

/** @param {{ hours?: number }} body */
export async function purgeLokiLogs(body = {}) {
  const { data } = await api.post('/api/logs/loki/purge', body)
  return data
}
