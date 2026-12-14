import { describe, expect, it } from 'vitest'
import { buildNetworkTrialChecks, networkTrialReachabilitySupported } from './networkTrialChecks.js'

describe('networkTrialChecks', () => {
  it('marks reachability fields unavailable when API omits them', () => {
    const checks = buildNetworkTrialChecks({
      status: {},
      desired: { data: { ipv4: { address: '10.20.0.5' } } },
    })
    expect(checks.find((c) => c.id === 'staff')?.state).toBe('unavailable')
    expect(networkTrialReachabilitySupported({})).toBe(false)
  })

  it('maps trial_reachability when present', () => {
    const checks = buildNetworkTrialChecks({
      status: { trial_reachability: { data_http: true, internet: false, dns: true } },
      desired: { data: { ipv4: { address: '10.20.0.5' } } },
    })
    expect(checks.find((c) => c.id === 'staff')?.state).toBe('pass')
    expect(checks.find((c) => c.id === 'internet')?.state).toBe('fail')
    expect(networkTrialReachabilitySupported({ trial_reachability: { data_http: true } })).toBe(true)
  })
})
