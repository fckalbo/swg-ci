/** Placeholder gateway hosts that should fall back to appliance IPv4 in PAC exports. */
const PLACEHOLDER_GATEWAY_HOSTS = new Set(['127.0.0.1', 'localhost', '::1'])

const IPV4_PATTERN =
  /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$/

/**
 * @param {string | null | undefined} host
 */
export function isPlaceholderGatewayHost(host) {
  const h = String(host ?? '').trim().toLowerCase()
  return !h || PLACEHOLDER_GATEWAY_HOSTS.has(h)
}

/**
 * @param {string | null | undefined} host
 */
export function isIpv4Address(host) {
  return IPV4_PATTERN.test(String(host ?? '').trim())
}

/**
 * Pick client proxy IPv4 from appliance network intent (data NIC first, then management).
 * @param {{ management?: { dhcp4?: boolean, ipv4?: { address?: string } }, data?: { enabled?: boolean, dhcp4?: boolean, ipv4?: { address?: string } } | null }} desired
 * @returns {string | null}
 */
export function pickApplianceGatewayIpv4(desired) {
  if (!desired) return null
  const data = desired.data
  if (data?.enabled && !data.dhcp4 && data.ipv4?.address) {
    return String(data.ipv4.address).trim()
  }
  const mgmt = desired.management
  if (mgmt && !mgmt.dhcp4 && mgmt.ipv4?.address) {
    return String(mgmt.ipv4.address).trim()
  }
  return null
}

/**
 * Resolve PAC/GPO gateway host: keep operator FQDN/IP unless profile is still a placeholder.
 * @param {{ gateway_host?: string, suggested_gateway_host?: string | null }} profile
 * @param {string | null | undefined} [suggestedIpv4]
 */
export function resolveGatewayHostForPac(profile, suggestedIpv4) {
  const host = String(profile?.gateway_host ?? '').trim()
  if (!isPlaceholderGatewayHost(host)) return host
  const fallback = String(suggestedIpv4 ?? profile?.suggested_gateway_host ?? '').trim()
  if (fallback) return fallback
  return ''
}
