/**
 * W9-6 part B (design §8): pure readers for "Use my monitoring".
 *
 * - GET/PUT /admin/monitoring/own (require_role("superadmin"), interactive session; own_monitoring.py
 *   get_own_monitoring / put_own_monitoring): `switchView` reads it. `applied`, `still_running` and,
 *   from backend round 3 (CTO RULING W9-6 Q-APPLIED), `not_answering` are shown as returned; the console
 *   derives no rule of its own, except that a service named in `not_answering` is never shown as applied.
 * - GET /admin/effective-config (require_role("auditor")) `modules.obs_full`: `consoleView` reads the
 *   console's own view (CTO RULING W9-6 PROBE HONESTY). `not_answering` and `not_verified` are never
 *   shown as off, and an unknown value is "not checked yet".
 * - GET /admin/edition `own_monitoring_probe` is null while the switch is off (effective_config.py).
 */

export const OWN_MONITORING_PATH = '/settings/own-monitoring'
export const GRAFANA_OFF_PATH = '/settings/own-monitoring/grafana'

/** The views the console knows (own_monitoring.view_state). */
export const VIEW_STATES = ['running', 'off_by_choice', 'down', 'not_answering', 'not_verified']

const names = (v) => (Array.isArray(v) ? v.map((s) => String(s)).filter(Boolean) : [])

/**
 * @param {unknown} answer GET or PUT /admin/monitoring/own
 * @returns {null | {
 *   kind: 'off' | 'applied' | 'not_applied' | 'not_verified' | 'nothing_here',
 *   on: boolean, stops: string[], applied: boolean | null, stillRunning: string[],
 *   notAnswering: string[] | null, updatedBy: string, updatedAt: Date | null,
 * }} null when the answer cannot be read
 */
export function switchView(answer) {
  if (!answer || typeof answer !== 'object' || Array.isArray(answer)) return null
  const a = /** @type {Record<string, unknown>} */ (answer)
  if (typeof a.on !== 'boolean') return null
  const stops = names(a.stops)
  const stillRunning = names(a.still_running)
  // Round 3 adds the field; until then it is absent (null here, nothing rendered).
  const notAnswering = Array.isArray(a.not_answering) ? names(a.not_answering) : null
  const applied = typeof a.applied === 'boolean' ? a.applied : null
  const when = typeof a.updated_at === 'string' ? new Date(a.updated_at) : null
  const updatedAt = when && !Number.isNaN(when.getTime()) ? when : null
  const updatedBy = typeof a.updated_by === 'string' ? a.updated_by.trim() : ''
  let kind
  if (a.nothing_to_stop === true || a.edition_runs_set === false || stops.length === 0) kind = 'nothing_here'
  else if (!a.on) kind = 'off'
  else if (stillRunning.length || notAnswering?.length || applied === false) kind = 'not_applied'
  else if (applied === true) kind = 'applied'
  else kind = 'not_verified'
  return { kind, on: a.on, stops, applied, stillRunning, notAnswering, updatedBy, updatedAt }
}

const REASON_KIND = {
  own_monitoring_not_applied: 'not_applied',
  own_monitoring_not_answering: 'not_answering',
  own_monitoring_not_verified: 'not_verified',
}

/**
 * @param {unknown} effective GET /admin/effective-config
 * @returns {{
 *   kind: 'off_by_choice' | 'not_applied' | 'not_answering' | 'not_verified' | 'none',
 *   views: { name: string, view: string }[],
 *   probe: { kind: 'age' | 'stale' | 'never', seconds: number | null },
 * }}
 */
export function consoleView(effective) {
  const meta = /** @type {Record<string, any> | undefined} */ (
    effective && typeof effective === 'object' ? /** @type {any} */ (effective).modules?.obs_full : undefined
  )
  const om = meta && typeof meta.own_monitoring === 'object' && meta.own_monitoring ? meta.own_monitoring : null
  const raw = om && om.views && typeof om.views === 'object' ? om.views : {}
  const views = Object.keys(raw).map((name) => ({
    name,
    view: VIEW_STATES.includes(raw[name]) ? raw[name] : 'not_verified',
  }))
  let kind = 'none'
  if (meta?.state === 'off_by_choice' && meta?.reason === 'own_monitoring') kind = 'off_by_choice'
  else if (om) kind = REASON_KIND[meta?.reason] || 'not_verified'
  const age = typeof om?.probe_age_s === 'number' && Number.isFinite(om.probe_age_s) ? om.probe_age_s : null
  const probe =
    om?.stale === false && age !== null
      ? { kind: /** @type {const} */ ('age'), seconds: Math.round(age) }
      : { kind: age === null ? /** @type {const} */ ('never') : /** @type {const} */ ('stale'), seconds: null }
  return { kind: /** @type {any} */ (kind), views, probe }
}

/**
 * The switch is on here: GET /admin/edition carries `own_monitoring_probe` (null while it is off).
 * @param {unknown} edition
 */
export function switchOnHere(edition) {
  const p = edition && typeof edition === 'object' ? /** @type {any} */ (edition).own_monitoring_probe : null
  return Boolean(p && typeof p === 'object')
}

/**
 * The log store is off by the switch: obs_full false on GET /admin/edition while the switch is on
 * (effective.py turns obs_full off only when every service is confirmed off by choice).
 * @param {unknown} edition
 */
export function logStoreOffByChoice(edition) {
  return switchOnHere(edition) && /** @type {any} */ (edition).modules?.obs_full === false
}

/**
 * Why a PUT or GET failed, in the console's own vocabulary (never the server text).
 * @param {unknown} err
 * @returns {'conflict' | 'not_applied' | 'not_allowed' | 'unknown'}
 */
export function refusalKind(err) {
  const status = /** @type {any} */ (err)?.response?.status
  if (status === 409) return 'conflict'
  if (status === 503) return 'not_applied'
  if (status === 401 || status === 403) return 'not_allowed'
  return 'unknown'
}

/**
 * A list of names in the reader's language ("A, B and C").
 * @param {string[]} items
 * @param {string} lang
 */
export function listNames(items, lang) {
  try {
    return new Intl.ListFormat(lang || 'en', { style: 'long', type: 'conjunction' }).format(items)
  } catch {
    return items.join(', ')
  }
}
