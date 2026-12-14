const CANONICAL = ['connection', 'import', 'people', 'computers']

/** Map legacy ?tab= values from the old Identity hub. */
const LEGACY = {
  configuration: 'connection',
  users: 'people',
}

/**
 * @param {string | null | undefined} raw
 * @returns {'connection' | 'import' | 'people' | 'computers' | null}
 */
export function normalizeDirectoryTab(raw) {
  if (!raw) return null
  const mapped = LEGACY[raw] || raw
  return CANONICAL.includes(mapped) ? /** @type {const} */ (mapped) : null
}

/**
 * Pick the first tab this principal may open.
 * @param {{ showConfig: boolean, showUsers: boolean }} gates
 */
export function defaultDirectoryTab({ showConfig, showUsers }) {
  if (showConfig) return 'connection'
  if (showUsers) return 'people'
  return 'connection'
}

/**
 * @param {string} tab
 * @param {{ showConfig: boolean, showUsers: boolean }} gates
 */
export function directoryTabAllowed(tab, { showConfig, showUsers }) {
  if (tab === 'connection' || tab === 'import') return showConfig
  if (tab === 'people' || tab === 'computers') return showUsers
  return false
}
