import { api } from '@/shared/lib/api.js'

/** @param {{ state?: string, since?: string, mine?: boolean, kind?: string }} [params] */
export async function listTasks(params = {}) {
  const { data } = await api.get('/api/v1/tasks', { params })
  return data
}

/** @param {string} id */
export async function getTask(id) {
  const { data } = await api.get(`/api/v1/tasks/${encodeURIComponent(id)}`)
  return data
}

/** @param {string} id */
export async function cancelTask(id) {
  const { data } = await api.post(`/api/v1/tasks/${encodeURIComponent(id)}/cancel`)
  return data
}
