/** Management-plane operator consoles. Never leftover Grafana :3001. Never a data-plane IP. */

export const GRAFANA_OPERATOR_PATH = '/grafana/'
export const KEYCLOAK_PORT = 8090
export const PROMETHEUS_PORT = 9090
export const ALERTMANAGER_PORT = 9093
/** Goblin remote-browser relay on the data plane. Not management. Not Envoy admin. */
export const REMOTE_BROWSER_PORT = 4443

/**
 * @param {string} raw
 * @returns {string}
 */
export function normalizeOperatorHostname(raw) {
  const host = String(raw || '').trim()
  if (!host) return '127.0.0.1'
  return host.replace(/^\[/, '').replace(/\]$/, '').split('/')[0].split(':')[0] || '127.0.0.1'
}

/**
 * Same-origin Grafana on Admin :8080. Optional Vite base; never :3001.
 * @param {{ grafanaBase?: string }} [opts]
 */
export function grafanaOperatorUrl(opts = {}) {
  const fromEnv = typeof opts.grafanaBase === 'string' ? opts.grafanaBase : ''
  const base = (fromEnv || '/grafana').replace(/\/+$/, '')
  const path = `${base || '/grafana'}/`
  if (path.includes(':3001')) {
    return GRAFANA_OPERATOR_PATH
  }
  return path.startsWith('/') ? path : GRAFANA_OPERATOR_PATH
}

/**
 * @param {{ hostname?: string, protocol?: string }} [opts]
 */
export function keycloakOperatorUrl(opts = {}) {
  const host = normalizeOperatorHostname(opts.hostname)
  const proto = opts.protocol === 'https:' ? 'https' : 'http'
  return `${proto}://${host}:${KEYCLOAK_PORT}`
}

/**
 * @param {{ hostname?: string, protocol?: string }} [opts]
 */
export function prometheusOperatorUrl(opts = {}) {
  const host = normalizeOperatorHostname(opts.hostname)
  const proto = opts.protocol === 'https:' ? 'https' : 'http'
  return `${proto}://${host}:${PROMETHEUS_PORT}`
}

/**
 * @param {{ hostname?: string, protocol?: string }} [opts]
 */
export function alertmanagerOperatorUrl(opts = {}) {
  const host = normalizeOperatorHostname(opts.hostname)
  const proto = opts.protocol === 'https:' ? 'https' : 'http'
  return `${proto}://${host}:${ALERTMANAGER_PORT}`
}

/**
 * Goblin UI is data-plane :4443. Never use the Admin/management hostname.
 * Empty when data host is unknown (hide the button).
 * @param {{ dataHostname?: string }} [opts]
 */
export function remoteBrowserOperatorUrl(opts = {}) {
  const raw = String(opts.dataHostname || '').trim()
  if (!raw) return ''
  const host = normalizeOperatorHostname(raw)
  if (!host || host === '127.0.0.1' || host === 'localhost') return ''
  return `https://${host}:${REMOTE_BROWSER_PORT}`
}

/**
 * Same-origin Grafana Loki Explore for a DLP correlation_id.
 * Never :3001, never absolute data-plane IP, never raw LogQL from the browser beyond this builder.
 * @param {string} correlationId
 * @param {{ grafanaBase?: string }} [opts]
 * @returns {string} empty when correlationId missing
 */
export function grafanaLokiExploreUrlForCorrelation(correlationId, opts = {}) {
  const corr = String(correlationId || '').trim()
  if (!corr) return ''
  // Escape for LogQL double-quoted / backtick-safe filter: keep alnum + common corr chars.
  const safe = corr.replace(/[^a-zA-Z0-9_.:-]/g, '')
  if (!safe) return ''
  const base = grafanaOperatorUrl({ grafanaBase: opts.grafanaBase }).replace(/\/+$/, '')
  const expr = `{container=~"swg-dlp-worker|swg-dlp-engine"} |= \`${safe}\``
  const left = {
    datasource: 'loki',
    queries: [{ refId: 'A', expr, queryType: 'range' }],
    range: { from: 'now-6h', to: 'now' },
  }
  const params = new URLSearchParams()
  params.set('orgId', '1')
  params.set('left', JSON.stringify(left))
  const url = `${base}/explore?${params.toString()}`
  if (url.includes(':3001')) return `${GRAFANA_OPERATOR_PATH}explore`
  return url
}

/**
 * Management hops use the management address the sidecar knows (never the browser host alone).
 * Alertmanager is empty when loopback-only on the pack (P-j).
 * Keycloak is empty unless SSO is on (P-j).
 * Prometheus is never linked: :9090 is loopback only on every layout (W9-2 ruling R1). A customer
 * Prometheus reads /federate on :8443 with a metrics token; operators use Grafana.
 * Grafana opens only for admin / superadmin.
 * @param {{
 *   hostname?: string,
 *   protocol?: string,
 *   grafanaBase?: string,
 *   dataHostname?: string,
 *   layout?: string,
 *   roles?: string[] | null,
 *   managementHostname?: string,
 *   ssoEnabled?: boolean,
 *   alertmanagerPublished?: boolean,
 * }} [opts]
 */
export function buildOperatorToolLinks(opts = {}) {
  const remoteBrowser = remoteBrowserOperatorUrl({ dataHostname: opts.dataHostname })
  const roles = Array.isArray(opts.roles) ? opts.roles : []
  const grafanaAllowed = roles.includes('admin') || roles.includes('superadmin')
  const mgmtHost = normalizeOperatorHostname(opts.managementHostname || opts.hostname)
  const mgmtOpts = { hostname: mgmtHost, protocol: opts.protocol }
  const ssoOn = opts.ssoEnabled === true
  // Default: Alertmanager is loopback-only on product packs; only show when explicitly published.
  const amPublished = opts.alertmanagerPublished === true || (opts.layout === 'ha' && opts.alertmanagerPublished !== false)
  return {
    grafana: grafanaAllowed ? grafanaOperatorUrl({ grafanaBase: opts.grafanaBase }) : '',
    keycloak: ssoOn ? keycloakOperatorUrl(mgmtOpts) : '',
    prometheus: '',
    alertmanager: amPublished ? alertmanagerOperatorUrl(mgmtOpts) : '',
    remoteBrowser,
  }
}
