import { describe, expect, it } from 'vitest'
import {
  isPlaceholderGatewayHost,
  pickApplianceGatewayIpv4,
  resolveGatewayHostForPac,
} from './clientGatewayHost.js'

describe('clientGatewayHost', () => {
  it('treats loopback defaults as placeholders', () => {
    expect(isPlaceholderGatewayHost('127.0.0.1')).toBe(true)
    expect(isPlaceholderGatewayHost('localhost')).toBe(true)
    expect(isPlaceholderGatewayHost('')).toBe(true)
    expect(isPlaceholderGatewayHost('10.0.1.50')).toBe(false)
    expect(isPlaceholderGatewayHost('swg-gw.corp.local')).toBe(false)
  })

  it('prefers data NIC IPv4 over management', () => {
    const ip = pickApplianceGatewayIpv4({
      management: { dhcp4: false, ipv4: { address: '10.0.1.50' } },
      data: { enabled: true, dhcp4: false, ipv4: { address: '10.10.0.2' } },
    })
    expect(ip).toBe('10.10.0.2')
  })

  it('falls back to management when data disabled', () => {
    const ip = pickApplianceGatewayIpv4({
      management: { dhcp4: false, ipv4: { address: '192.168.122.50' } },
      data: { enabled: false },
    })
    expect(ip).toBe('192.168.122.50')
  })

  it('keeps explicit FQDN in PAC resolution', () => {
    expect(
      resolveGatewayHostForPac(
        { gateway_host: 'swg-gw.corp.local' },
        '10.0.1.50',
      ),
    ).toBe('swg-gw.corp.local')
  })

  it('uses suggested IPv4 when profile is placeholder', () => {
    expect(
      resolveGatewayHostForPac(
        { gateway_host: '127.0.0.1', suggested_gateway_host: '10.10.0.2' },
      ),
    ).toBe('10.10.0.2')
  })

  it('returns empty when placeholder and no suggestion', () => {
    expect(resolveGatewayHostForPac({ gateway_host: '', suggested_gateway_host: null })).toBe('')
    expect(resolveGatewayHostForPac({ gateway_host: '127.0.0.1', suggested_gateway_host: null })).toBe('')
  })
})
