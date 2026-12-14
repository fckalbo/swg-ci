import { isIpv4Address, isPlaceholderGatewayHost } from '@/features/network/lib/clientGatewayHost.js'

/** HA / appliance sidecar publish on the data plane. Community may override via env. */
export const SWG_ENROLL_PORT_DEFAULT = 8010

/**
 * @param {unknown} envPort
 * @returns {number}
 */
export function resolveEnrollPort(envPort) {
  if (envPort == null || envPort === '') return SWG_ENROLL_PORT_DEFAULT
  const n = Number(envPort)
  if (!Number.isFinite(n) || n < 1 || n > 65535) return SWG_ENROLL_PORT_DEFAULT
  return Math.trunc(n)
}

/**
 * A host no PC can enrol against: loopback (127.0.0.0/8, ::1, localhost) or unspecified
 * (0.0.0.0, ::). On a PC these mean the PC itself (F-087: the Lite image bakes
 * VITE_SWG_DATA_IP=127.0.0.1 and the gateway profile defaults to 127.0.0.1).
 * @param {unknown} host
 */
export function isLoopbackOrUnspecifiedHost(host) {
  const h = String(host ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '')
  if (!h) return true
  if (h === 'localhost' || h.endsWith('.localhost')) return true
  if (h === '::1' || h === '::' || h === '0:0:0:0:0:0:0:1') return true
  if (h === '0.0.0.0' || /^127\./.test(h)) return true
  return false
}

/**
 * An IPv4 address a PC can use for the data plane: not loopback, not unspecified, not the
 * management address.
 * @param {unknown} host
 * @param {string} mgmt
 */
function usableDataIpv4(host, mgmt) {
  const h = String(host ?? '').trim()
  if (!h || !isIpv4Address(h) || isLoopbackOrUnspecifiedHost(h)) return ''
  if (mgmt && h === mgmt) return ''
  return h
}

/**
 * Data-plane IPv4 only — never the management NIC (enroll is closed on mgmt), never loopback.
 * @param {{ data?: { ipv4?: { address?: string } } | null } | null | undefined} desired
 */
export function pickDataPlaneIpv4(desired) {
  return usableDataIpv4(desired?.data?.ipv4?.address, '')
}

/**
 * Host part of the enrolment URL the appliance reports (`enroll_server_url` from
 * GET /admin/endpoints/windows-agent, built from SWG_DATA_IP on the sidecar).
 * @param {unknown} url
 * @returns {{ host: string, port: number | null }}
 */
function parseServerEnrollUrl(url) {
  const raw = String(url ?? '').trim()
  if (!raw) return { host: '', port: null }
  try {
    const parsed = new URL(raw)
    if (parsed.protocol !== 'http:') return { host: '', port: null }
    const port = parsed.port ? Number(parsed.port) : null
    return { host: parsed.hostname, port: Number.isFinite(port) ? port : null }
  } catch {
    return { host: '', port: null }
  }
}

/**
 * Data address for enrolment, first usable of: the address the appliance reports
 * (SWG_DATA_IP), the data NIC of the network intent, the operator's gateway host, the
 * suggested gateway host, the build-time VITE_SWG_DATA_IP. Never loopback, never management.
 * @param {{
 *   serverEnrollUrl?: string | null,
 *   desired?: { data?: { ipv4?: { address?: string } } | null } | null,
 *   gatewayHost?: string | null,
 *   suggestedGatewayHost?: string | null,
 *   envDataIp?: string | null,
 *   managementIpv4?: string | null,
 * }} [opts]
 */
export function resolveEnrollHost(opts = {}) {
  const mgmt = String(opts.managementIpv4 ?? '').trim()
  const gw = String(opts.gatewayHost ?? '').trim()
  const candidates = [
    parseServerEnrollUrl(opts.serverEnrollUrl).host,
    pickDataPlaneIpv4(opts.desired),
    isPlaceholderGatewayHost(gw) ? '' : gw,
    opts.suggestedGatewayHost,
    opts.envDataIp,
  ]
  for (const candidate of candidates) {
    const host = usableDataIpv4(candidate, mgmt)
    if (host) return host
  }
  return ''
}

/**
 * Enrolment URL on the data plane: `http://<data address>:8010` (HTTP, frozen baseline).
 * Empty when no usable data address is known (caller shows the i18n fallback, never
 * window.location, the management address or loopback).
 * @param {{
 *   serverEnrollUrl?: string | null,
 *   desired?: object | null,
 *   gatewayHost?: string | null,
 *   suggestedGatewayHost?: string | null,
 *   envDataIp?: string | null,
 *   enrollPort?: unknown,
 *   managementIpv4?: string | null,
 * }} [opts]
 */
export function buildEnrollServerUrl(opts = {}) {
  const mgmt = String(opts.managementIpv4 ?? '').trim()
  const host = resolveEnrollHost({ ...opts, managementIpv4: mgmt })
  if (!host) return ''
  const server = parseServerEnrollUrl(opts.serverEnrollUrl)
  const port = server.host === host && server.port ? server.port : resolveEnrollPort(opts.enrollPort)
  return `http://${host}:${port}`
}

/**
 * Plain proxy address on the data plane (HTTP :80).
 * @param {object | null | undefined} desired
 */
export function buildDataProxyAddress(desired) {
  const host = pickDataPlaneIpv4(desired)
  if (!host) return ''
  return `${host}:80`
}
