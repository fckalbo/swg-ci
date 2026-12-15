import { resolveGatewayHostForPac } from './clientGatewayHost.js'

/**
 * Windows GPO / Intune style proxy snippet for manual distribution (direct proxy — no PAC).
 * @param {{ gateway_host: string, http_port: number, https_port: number, bypass_list: string[], upstream_parent_proxy_host?: string | null, upstream_parent_proxy_port?: number | null, suggested_gateway_host?: string | null }} profile
 */
export function buildGpoProxySnippet(profile) {
  const host = resolveGatewayHostForPac(profile)
  if (!host) return null
  const httpPort = profile.http_port || 80
  const bypass = (profile.bypass_list || []).join(';')
  const upstreamHost = (profile.upstream_parent_proxy_host || '').trim()
  const upstreamPort = profile.upstream_parent_proxy_port
  const upstreamLines =
    upstreamHost && upstreamPort
      ? [
          '',
          'Upstream cascade (appliance → parent proxy — configure on SWG appliance, not client GPO):',
          `Parent proxy: ${upstreamHost}:${upstreamPort}`,
        ]
      : []

  return [
    'Computer Configuration → Policies → Administrative Templates',
    '→ Google Chrome → Proxy server → "Proxy settings"',
    '',
    `Proxy mode: Fixed servers`,
    `HTTP proxy: ${host}:${httpPort}`,
    `HTTPS proxy: ${host}:${httpPort}`,
    `Bypass list: ${bypass || 'localhost;127.0.0.1'}`,
    ...upstreamLines,
    '',
    'Firefox (policies.json excerpt):',
    JSON.stringify(
      {
        Policies: {
          Proxy: {
            Mode: 'manual',
            HTTPProxy: `${host}:${httpPort}`,
            SSLProxy: `${host}:${httpPort}`,
            Passthrough: bypass || 'localhost, 127.0.0.1',
          },
        },
      },
      null,
      2,
    ),
  ].join('\n')
}
