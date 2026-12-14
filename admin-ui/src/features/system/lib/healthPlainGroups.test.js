import { describe, expect, it } from 'vitest'
import { gatewayRedundancy, groupHealthComponents } from './healthPlainGroups.js'

describe('groupHealthComponents', () => {
  it('places envoy in filtering group', () => {
    const groups = groupHealthComponents({
      components: [
        { id: 'envoy_a', status: 'healthy', name: 'Envoy A' },
        { id: 'grafana', status: 'healthy', name: 'Grafana' },
      ],
    })
    expect(groups.find((g) => g.id === 'filtering')?.rows.map((r) => r.id)).toEqual(['envoy_a'])
    expect(groups.find((g) => g.id === 'console')?.rows.map((r) => r.id)).toEqual(['grafana'])
  })
})

describe('gatewayRedundancy', () => {
  it('detects single gateway down (Y02)', () => {
    const r = gatewayRedundancy({
      components: [
        { id: 'envoy_a', status: 'unhealthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
    })
    expect(r.singleGatewayDown).toBe(true)
  })
})
