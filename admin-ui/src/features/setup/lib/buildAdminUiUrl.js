import { isIpv4Address } from '@/features/network/lib/clientGatewayHost.js'

/**
 * @param {{ managementIpv4?: string, windowOrigin?: string }} opts
 */
export function buildAdminUiUrl(opts = {}) {
  const origin = opts.windowOrigin || (typeof window !== 'undefined' ? window.location.origin : '')
  const mgmt = String(opts.managementIpv4 ?? '').trim()
  if (!mgmt || !isIpv4Address(mgmt)) {
    return { url: origin ? `${origin}/` : '—', source: 'browser' }
  }
  if (typeof window !== 'undefined') {
    const host = window.location.hostname
    if (host === mgmt || host === 'localhost' || host === '127.0.0.1') {
      return { url: `${origin}/`, source: 'browser' }
    }
  }
  const proto = typeof window !== 'undefined' ? window.location.protocol : 'https:'
  const port = typeof window !== 'undefined' && window.location.port ? `:${window.location.port}` : ''
  return { url: `${proto}//${mgmt}${port}/`, source: 'management' }
}
