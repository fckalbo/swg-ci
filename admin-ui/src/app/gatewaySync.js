/** All web-path hops the drawer can list (entry point + gateway copies). */
export const GATEWAY_IDS = ['haproxy', 'envoy_a', 'envoy_b']
/** Gateway copies only — what the top-bar n-of-m count uses (D-1). */
export const GATEWAY_COPY_IDS = ['envoy_a', 'envoy_b']
export const ENTRY_POINT_ID = 'haproxy'

/** Statuses that mean "this hop is not part of this box" — never count them. */
const ABSENT = new Set(['not_configured', 'not_in_edition'])

/**
 * Gateway copy ids expected for a layout (D-1: envoy_* only; HAProxy is the entry point).
 * @param {string | undefined | null} layout
 * @returns {string[]}
 */
export function gatewayIdsForLayout(layout) {
  const L = String(layout || '').trim().toLowerCase()
  if (L === 'lite' || L === 'standard') return ['envoy_a']
  if (L === 'ha') return ['envoy_a', 'envoy_b']
  // Unknown layout: count whatever real gateway-copy rows the health API returned.
  return GATEWAY_COPY_IDS
}

/**
 * Other web-path parts (entry point) listed in the popover, not in the n-of-m count.
 * @param {unknown} components
 * @returns {{ id: string, status: string }[]}
 */
export function webPathOtherParts(components) {
  if (!Array.isArray(components)) return []
  return components
    .filter((entry) => entry && String(entry.id) === ENTRY_POINT_ID && !ABSENT.has(String(entry.status || '')))
    .map((entry) => ({ id: String(entry.id), status: String(entry.status || '') }))
}

/**
 * @param {unknown} components
 * @param {{ layout?: string | null }} [opts]
 * @returns {{ state: 'sync' | 'attention' | 'unknown', up: number, total: number, entryPointDown: boolean }}
 */
export function gatewaySyncState(components, opts = {}) {
  if (!Array.isArray(components)) return { state: 'unknown', up: 0, total: 0, entryPointDown: false }
  const wanted = new Set(gatewayIdsForLayout(opts.layout))
  const gates = components.filter((entry) => {
    if (!entry || !wanted.has(String(entry.id))) return false
    if (ABSENT.has(String(entry.status || ''))) return false
    return true
  })
  const entry = components.find((entry) => entry && String(entry.id) === ENTRY_POINT_ID)
  const entryPointDown = Boolean(
    entry && !ABSENT.has(String(entry.status || '')) && (entry.status === 'unhealthy' || entry.status === 'proxy_down'),
  )
  if (!gates.length) return { state: 'unknown', up: 0, total: 0, entryPointDown }
  const healthy = gates.filter((entry) => entry.status === 'healthy')
  const unhealthy = gates.filter((entry) => entry.status === 'unhealthy' || entry.status === 'proxy_down')
  if (entryPointDown || unhealthy.length) {
    return { state: 'attention', up: healthy.length, total: gates.length, entryPointDown }
  }
  if (healthy.length === gates.length) {
    return { state: 'sync', up: healthy.length, total: gates.length, entryPointDown: false }
  }
  return { state: 'unknown', up: healthy.length, total: gates.length, entryPointDown }
}

/**
 * @param {number | undefined} timestamp
 * @param {string} locale
 * @param {number} [now]
 */
export function formatCheckedAgo(timestamp, locale, now = Date.now()) {
  if (!timestamp) return ''
  const seconds = Math.max(0, Math.round((now - timestamp) / 1000))
  const rtf = new Intl.RelativeTimeFormat(locale || 'en-US', { numeric: 'auto' })
  if (seconds < 60) return rtf.format(-seconds, 'second')
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return rtf.format(-minutes, 'minute')
  return rtf.format(-Math.round(minutes / 60), 'hour')
}
