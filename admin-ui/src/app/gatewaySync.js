/** Data-plane hops the top bar can speak about without inventing a sync time. */
export const GATEWAY_IDS = ['haproxy', 'envoy_a', 'envoy_b']

/** Statuses that mean "this hop is not part of this box" — never count them. */
const ABSENT = new Set(['not_configured', 'not_in_edition'])

/**
 * Gateway ids expected for a layout. Single-box packs: HAProxy + Envoy A only.
 * @param {string | undefined | null} layout
 * @returns {string[]}
 */
export function gatewayIdsForLayout(layout) {
  const L = String(layout || '').trim().toLowerCase()
  if (L === 'lite' || L === 'standard') return ['haproxy', 'envoy_a']
  if (L === 'ha') return ['haproxy', 'envoy_a', 'envoy_b']
  // Unknown layout: count whatever real gateway rows the health API returned.
  return GATEWAY_IDS
}

/**
 * @param {unknown} components
 * @param {{ layout?: string | null }} [opts]
 * @returns {{ state: 'sync' | 'attention' | 'unknown', up: number, total: number }}
 */
export function gatewaySyncState(components, opts = {}) {
  if (!Array.isArray(components)) return { state: 'unknown', up: 0, total: 0 }
  const wanted = new Set(gatewayIdsForLayout(opts.layout))
  const gates = components.filter((entry) => {
    if (!entry || !wanted.has(String(entry.id))) return false
    // F-017: a leftover not_configured envoy_b must not spoil Lite sync.
    if (ABSENT.has(String(entry.status || ''))) return false
    return true
  })
  if (!gates.length) return { state: 'unknown', up: 0, total: 0 }
  const healthy = gates.filter((entry) => entry.status === 'healthy')
  const unhealthy = gates.filter((entry) => entry.status === 'unhealthy' || entry.status === 'proxy_down')
  if (unhealthy.length) return { state: 'attention', up: healthy.length, total: gates.length }
  if (healthy.length === gates.length) return { state: 'sync', up: healthy.length, total: gates.length }
  return { state: 'unknown', up: healthy.length, total: gates.length }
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
