import { resolveGatewayHostForPac } from './clientGatewayHost.js'

/**
 * Build proxy chain for PAC (edge gateway first, optional upstream parent fallback).
 * @param {{ gateway_host: string, http_port: number, https_port: number, upstream_parent_proxy_host?: string | null, upstream_parent_proxy_port?: number | null, suggested_gateway_host?: string | null }} profile
 */
function buildProxyChain(profile) {
  const host = resolveGatewayHostForPac(profile)
  if (!host) return null
  const httpPort = profile.http_port || 80
  const httpsPort = profile.https_port || 443
  const upstreamHost = (profile.upstream_parent_proxy_host || '').trim()
  const upstreamPort = profile.upstream_parent_proxy_port

  const edge = `PROXY ${host}:${httpPort}`
  const edgeHttps = `PROXY ${host}:${httpsPort}`

  if (upstreamHost && upstreamPort) {
    const parent = `PROXY ${upstreamHost}:${upstreamPort}`
    return `${edge}; ${parent}; ${edgeHttps}; ${parent}`
  }

  return `${edge}; ${edgeHttps}`
}

/**
 * Build a fail-closed PAC file from the client gateway profile.
 * @param {{ gateway_host: string, http_port: number, https_port: number, bypass_list: string[], upstream_parent_proxy_host?: string | null, upstream_parent_proxy_port?: number | null }} profile
 */
export function buildClientGatewayPac(profile) {
  const proxyChain = buildProxyChain(profile)
  if (!proxyChain) return null
  const bypass = (profile.bypass_list || []).map((x) => String(x).trim()).filter(Boolean)
  const bypassChecks = bypass
    .map((entry) => {
      if (entry.startsWith('*.')) {
        const suffix = entry.slice(2).replace(/"/g, '\\"')
        return `      shExpMatch(host, "*.${suffix}")`
      }
      const safe = entry.replace(/"/g, '\\"')
      return `      shExpMatch(host, "${safe}")`
    })
    .join(' ||\n')

  const bypassBlock =
    bypassChecks.length > 0
      ? `  if (isPlainHostName(host) ||\n${bypassChecks}) {\n    return "DIRECT";\n  }`
      : `  if (isPlainHostName(host)) {\n    return "DIRECT";\n  }`

  const upstreamNote =
    profile.upstream_parent_proxy_host && profile.upstream_parent_proxy_port
      ? '\n// Upstream parent proxy configured — PAC chain: edge SWG then parent fallback.'
      : ''

  return `// AI-SWG client gateway PAC — generated from Admin → Settings → Network${upstreamNote}
function FindProxyForURL(url, host) {
${bypassBlock}
  return "${proxyChain}";
}
`
}

/**
 * Windows GPO / Intune style proxy snippet for manual distribution.
 * @param {{ gateway_host: string, http_port: number, https_port: number, bypass_list: string[], upstream_parent_proxy_host?: string | null, upstream_parent_proxy_port?: number | null }} profile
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
