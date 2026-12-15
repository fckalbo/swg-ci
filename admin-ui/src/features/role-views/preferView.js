import { ROLE_VIEW_IDS } from './catalog.js'

const STORAGE_KEY = 'amastan.roleView'

/** @returns {import('./catalog.js').RoleViewId | null} */
export function readPreferredView() {
  try {
    const raw = String(localStorage.getItem(STORAGE_KEY) || '').trim()
    if (ROLE_VIEW_IDS.includes(/** @type {import('./catalog.js').RoleViewId} */ (raw))) {
      return /** @type {import('./catalog.js').RoleViewId} */ (raw)
    }
  } catch {
    /* private mode / SSR */
  }
  return null
}

/** @param {import('./catalog.js').RoleViewId} viewId */
export function writePreferredView(viewId) {
  try {
    localStorage.setItem(STORAGE_KEY, viewId)
  } catch {
    /* ignore */
  }
}
