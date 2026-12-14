import { describe, expect, it } from 'vitest'
import { computePilotReady } from './usePilotReady.js'

describe('computePilotReady', () => {
  it('requires licence, network, and a live endpoint', () => {
    expect(
      computePilotReady({
        licenseStatus: 'ACTIVE',
        hostManageable: true,
        networkStatus: { setup_required: false },
        liveEndpointCount: 1,
      }).isReady,
    ).toBe(true)
  })

  it('is not ready without endpoints', () => {
    expect(
      computePilotReady({
        licenseStatus: 'GRACE',
        hostManageable: true,
        networkStatus: { setup_required: false },
        liveEndpointCount: 0,
      }).isReady,
    ).toBe(false)
  })

  it('skips network gate when host is not manageable', () => {
    expect(
      computePilotReady({
        licenseStatus: 'ACTIVE',
        hostManageable: false,
        networkStatus: { setup_required: true },
        liveEndpointCount: 2,
      }).networkOk,
    ).toBe(true)
  })
})
