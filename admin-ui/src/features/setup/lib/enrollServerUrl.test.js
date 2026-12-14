import { describe, expect, it } from 'vitest'
import {
  buildDataProxyAddress,
  buildEnrollServerUrl,
  pickDataPlaneIpv4,
  resolveEnrollHost,
} from './enrollServerUrl.js'

describe('enrollServerUrl', () => {
  it('picks data plane IPv4 from desired document', () => {
    expect(pickDataPlaneIpv4({ data: { ipv4: { address: '10.20.0.5' } } })).toBe('10.20.0.5')
    expect(pickDataPlaneIpv4({ data: { ipv4: { address: 'not-an-ip' } } })).toBe('')
  })

  it('builds HTTP :8010 enrol URL from data plane only', () => {
    const url = buildEnrollServerUrl({
      desired: { data: { ipv4: { address: '10.20.0.5' } } },
      gatewayHost: '10.10.0.5',
    })
    expect(url).toBe('http://10.20.0.5:8010')
  })

  it('never returns the management address as enrol host', () => {
    expect(
      buildEnrollServerUrl({
        desired: { data: { ipv4: { address: '10.10.0.5' } } },
        managementIpv4: '10.10.0.5',
      }),
    ).toBe('')
    expect(
      buildEnrollServerUrl({
        desired: null,
        gatewayHost: '10.10.0.5',
        managementIpv4: '10.10.0.5',
      }),
    ).toBe('')
  })

  it('returns data plane when distinct from management', () => {
    expect(
      buildEnrollServerUrl({
        desired: { data: { ipv4: { address: '10.20.0.5' } } },
        managementIpv4: '10.10.0.5',
      }),
    ).toBe('http://10.20.0.5:8010')
  })

  it('builds data proxy :80 address', () => {
    expect(buildDataProxyAddress({ data: { ipv4: { address: '10.20.0.5' } } })).toBe('10.20.0.5:80')
  })

  it('resolveEnrollHost ignores placeholder gateway', () => {
    expect(resolveEnrollHost({ gatewayHost: 'gateway.example.invalid' })).toBe('')
  })
})
