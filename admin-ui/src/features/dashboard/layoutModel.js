import { widgetById } from './registry.js'

/**
 * Pure helpers over the W8C-2 layout answer (sidecar/app/dashboard/routes.py):
 * GET /api/user/dashboard → { version, source: 'mine'|'company'|'role', role, active,
 *   dashboards: [{ id, name, widgets: [{ id, size, order, state: 'available'|'licence-needed'|'not-measured',
 *   notMeasured?, licence? }] }], health_strip: [{ id, route, state, notMeasured? }], limits }.
 * PUT takes ids, sizes and order only (extra fields are refused by the server model).
 */

/** @param {any} layout */
export function activeDashboard(layout) {
  const list = Array.isArray(layout?.dashboards) ? layout.dashboards : []
  return list.find((d) => d.id === layout?.active) || list[0] || { id: 'main', name: '', widgets: [] }
}

/**
 * @template T
 * @param {T[]} widgets
 * @param {number} index
 * @param {number} delta
 * @returns {T[]}
 */
export function moveWidget(widgets, index, delta) {
  const to = index + delta
  if (index < 0 || index >= widgets.length || to < 0 || to >= widgets.length) return widgets
  const next = widgets.slice()
  const [w] = next.splice(index, 1)
  next.splice(to, 0, w)
  return next
}

/** Sizes the registry allows for a widget id (the server validates again on PUT). */
export function allowedSizes(id) {
  return widgetById(id)?.sizes ?? ['S', 'M', 'L']
}

/**
 * @param {any[]} widgets
 * @param {string} id
 * @param {'S'|'M'|'L'} size
 */
export function resizeWidget(widgets, id, size) {
  if (!allowedSizes(id).includes(size)) return widgets
  return widgets.map((w) => (w.id === id ? { ...w, size } : w))
}

/** @param {any[]} widgets @param {string} id */
export function removeWidget(widgets, id) {
  return widgets.filter((w) => w.id !== id)
}

/**
 * Add a catalog entry once, at its default size. A licence-needed entry is never newly added
 * (the server refuses it); a full dashboard stays as it is.
 * @param {any[]} widgets
 * @param {{ id: string, sizes: string[], defaultSize: string, licence_needed?: boolean }} entry
 * @param {number} max
 */
export function addWidget(widgets, entry, max) {
  if (!entry || entry.licence_needed) return widgets
  if (widgets.some((w) => w.id === entry.id)) return widgets
  if (widgets.length >= max) return widgets
  return [...widgets, { id: entry.id, size: entry.defaultSize, order: widgets.length, state: 'available' }]
}

/** @param {any[]} widgets */
function idsOnly(widgets) {
  return widgets.map((w, i) => ({ id: w.id, size: w.size, order: i }))
}

/**
 * The PUT body: every dashboard as the server returned it, with the active one replaced by the draft.
 * @param {any} layout
 * @param {any[]} draft
 */
export function toPutBody(layout, draft) {
  const active = activeDashboard(layout)
  const dashboards = (layout?.dashboards?.length ? layout.dashboards : [active]).map((d) => ({
    id: d.id,
    name: d.name || '',
    widgets: idsOnly(d.id === active.id ? draft : [...(d.widgets || [])].sort((a, b) => (a.order ?? 0) - (b.order ?? 0))),
  }))
  return { version: 1, active: active.id, dashboards }
}

/**
 * The server's refusal list from a 422 ``widget_refused`` answer, or null.
 * @param {any} error
 * @returns {{ id: string, reason: string }[] | null}
 */
export function refusalsFrom(error) {
  const detail = error?.response?.data?.detail
  if (error?.response?.status === 422 && detail?.code === 'widget_refused' && Array.isArray(detail.widgets)) {
    return detail.widgets.map((w) => ({ id: String(w.id), reason: String(w.reason) }))
  }
  return null
}

/** 12-column grid: S = 3, M = 6, L = 12; below 1024 px S and M take 6; below 768 px all take 12 (spec §3.2). */
export function gridSpanClass(size) {
  if (size === 'L') return 'col-span-12'
  if (size === 'M') return 'col-span-12 md:col-span-6'
  return 'col-span-12 md:col-span-6 lg:col-span-3'
}
