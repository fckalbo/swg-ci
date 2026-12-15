import { describe, expect, it } from 'vitest'
import { buildGpoProxySnippet } from './clientGatewayGpo.js'

describe('buildGpoProxySnippet', () => {
  it('returns a fixed-server GPO snippet without PAC', () => {
    const snippet = buildGpoProxySnippet({
      gateway_host: '10.0.1.50',
      http_port: 80,
      https_port: 443,
      bypass_list: ['127.0.0.1'],
    })
    expect(snippet).toContain('Proxy mode: Fixed servers')
    expect(snippet).toContain('HTTP proxy: 10.0.1.50:80')
    expect(snippet).not.toMatch(/PAC|FindProxyForURL/i)
  })

  it('returns null when host cannot be resolved', () => {
    expect(buildGpoProxySnippet({ gateway_host: '127.0.0.1', http_port: 80, bypass_list: [] })).toBeNull()
  })
})
