import { api } from '@/shared/lib/api.js'

/** W8C-2 per-person layout store and catalog (sidecar/app/dashboard/routes.py). */
export const layoutKeys = {
  layout: () => /** @type {const} */ (['dashboard', 'layout']),
  catalog: () => /** @type {const} */ (['dashboard', 'catalog']),
}

export async function getLayout() {
  return (await api.get('/api/user/dashboard')).data
}

/** @param {{ version: number, active: string, dashboards: any[] }} body ids, sizes and order only */
export async function putLayout(body) {
  return (await api.put('/api/user/dashboard', body)).data
}

export async function resetLayout() {
  return (await api.delete('/api/user/dashboard')).data
}

export async function getCatalog() {
  return (await api.get('/api/user/dashboard/catalog')).data
}
