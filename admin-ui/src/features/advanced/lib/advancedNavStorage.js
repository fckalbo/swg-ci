export const ADVANCED_NAV_KEY = 'amastan.nav.advanced'

/** Dispatched when SidebarNav (or dev toggle) changes advanced visibility in the same tab. */
export const ADVANCED_NAV_CHANGED_EVENT = 'amastan:advanced-nav-changed'

/** @param {boolean} [fallback] */
export function readAdvancedNavVisible(fallback = false) {
  try {
    const raw = window.localStorage.getItem(ADVANCED_NAV_KEY)
    if (raw == null) return fallback
    return Boolean(JSON.parse(raw))
  } catch {
    return fallback
  }
}

/**
 * @param {() => void} onStoreChange
 * @returns {() => void}
 */
export function subscribeAdvancedNav(onStoreChange) {
  if (typeof window === 'undefined') return () => {}

  const onStorage = (event) => {
    if (event.key === ADVANCED_NAV_KEY || event.key == null) onStoreChange()
  }
  const onLocal = () => onStoreChange()

  window.addEventListener('storage', onStorage)
  window.addEventListener(ADVANCED_NAV_CHANGED_EVENT, onLocal)
  window.addEventListener('focus', onLocal)

  return () => {
    window.removeEventListener('storage', onStorage)
    window.removeEventListener(ADVANCED_NAV_CHANGED_EVENT, onLocal)
    window.removeEventListener('focus', onLocal)
  }
}
