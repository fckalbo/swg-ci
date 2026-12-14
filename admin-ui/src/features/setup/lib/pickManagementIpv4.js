import { isIpv4Address } from '@/features/network/lib/clientGatewayHost.js'

/**
 * @param {object | null | undefined} desired
 * @param {{ management_address?: string } | null | undefined} isolation
 */
export function pickManagementIpv4(desired, isolation) {
  const fromDesired = String(desired?.management?.ipv4?.address ?? '').trim()
  if (fromDesired && isIpv4Address(fromDesired)) return fromDesired
  const fromIso = String(isolation?.management_address ?? '').trim()
  if (fromIso && isIpv4Address(fromIso)) return fromIso
  return ''
}
