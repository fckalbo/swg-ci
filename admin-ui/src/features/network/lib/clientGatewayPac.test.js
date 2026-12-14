import { describe, expect, it } from 'vitest'
import { buildClientGatewayPac, buildGpoProxySnippet } from './clientGatewayPac.js'

describe('buildClientGatewayPac', () => {
  it('returns edge-only chain without upstream parent', () => {
    const pac = buildClientGatewayPac({
      gateway_host: '10.0.1.50',
      http_port: 80,
      https_port: 443,
      bypass_list: ['127.0.0.1'],
    })
    expect(pac).toContain('PROXY 10.0.1.50:80')
    expect(pac).toContain('PROXY 10.0.1.50:443')
    expect(pac).not.toContain('parent fallback')
  })

  it('appends upstream parent proxy fallback when configured', () => {
    const pac = buildClientGatewayPac({
      gateway_host: '10.0.1.50',
      http_port: 80,
      https_port: 443,
      bypass_list: [],
      upstream_parent_proxy_host: 'parent-proxy.corp.local',
      upstream_parent_proxy_port: 8080,
    })
    expect(pac).toContain('PROXY 10.0.1.50:80; PROXY parent-proxy.corp.local:8080')
    expect(pac).toContain('parent fallback')
  })

  it('uses suggested appliance IPv4 when gateway is placeholder', () => {
    const pac = buildClientGatewayPac({
      gateway_host: '127.0.0.1',
      http_port: 80,
      https_port: 443,
      bypass_list: [],
      suggested_gateway_host: '192.168.123.50',
    })
    expect(pac).toContain('PROXY 192.168.123.50:80')
    expect(pac).not.toContain('127.0.0.1')
  })

  it('returns null when placeholder has no appliance suggestion (never 127.0.0.1)', () => {
    const profile = {
      gateway_host: '127.0.0.1',
      http_port: 80,
      https_port: 443,
      bypass_list: [],
      suggested_gateway_host: null,
    }
    expect(buildClientGatewayPac(profile)).toBeNull()
    expect(buildGpoProxySnippet(profile)).toBeNull()
  })
})
