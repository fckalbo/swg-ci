/** Names the old Logs page sent that are not Promtail `container` labels. */
export const FORBIDDEN_LOG_SERVICE_ALIASES = new Set(['all', 'sidecar'])

/** Busiest HA classify replica; prefer this over quiet first-alpha names (milvus-etcd). */
export const PREFERRED_LOG_SERVICE = 'swg-sidecar-a'

/**
 * @param {unknown} data GET /api/logs/services body or an already-unwrapped string[]
 * @returns {string[]}
 */
export function normalizeLogServiceList(data) {
  const raw = Array.isArray(data) ? data : Array.isArray(data?.services) ? data.services : []
  const out = []
  const seen = new Set()
  for (const item of raw) {
    const name = typeof item === 'string' ? item : item?.name || item?.id || ''
    const trimmed = String(name).trim()
    if (!trimmed) continue
    if (FORBIDDEN_LOG_SERVICE_ALIASES.has(trimmed.toLowerCase())) continue
    const key = trimmed.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(trimmed)
  }
  return out
}

/**
 * @param {unknown} services
 * @param {string} [current]
 * @returns {string}
 */
export function pickDefaultLogService(services, current = '') {
  const list = normalizeLogServiceList(services)
  const cur = String(current || '').trim()
  if (cur && list.includes(cur)) return cur
  if (list.includes(PREFERRED_LOG_SERVICE)) return PREFERRED_LOG_SERVICE
  return list[0] || ''
}

/** True only for a concrete allowlisted container name the BFF will accept. */
export function canQueryLogs(service) {
  const s = String(service || '').trim()
  if (!s) return false
  return !FORBIDDEN_LOG_SERVICE_ALIASES.has(s.toLowerCase())
}

/**
 * Friendly service names (founder pack doc 20 §6 fix 5). Container names stay visible in small print
 * so support can still ask for "swg-sidecar-a".
 * @type {[RegExp, string][]}
 */
export const LOG_SERVICE_GROUPS = [
  [/sidecar|haproxy|envoy/, 'Web filtering'],
  [/triton|milvus|edge-ai|classifier/, 'AI checks'],
  [/keycloak|pomerium|ztna|ldap/, 'Access & login'],
  [/blocky|dns/, 'DNS'],
  [/clamav|dlp|scan/, 'Files & DLP'],
  [/goblin|rbi/, 'Remote browser'],
  [/mail|email|rspamd/, 'Email'],
]

/** @param {string} name container name @returns {string} */
export function friendlyLogService(name) {
  const n = String(name || '').toLowerCase()
  for (const [re, label] of LOG_SERVICE_GROUPS) if (re.test(n)) return label
  return 'System'
}
