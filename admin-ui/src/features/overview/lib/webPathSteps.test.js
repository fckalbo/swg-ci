import { describe, expect, it } from 'vitest'
import { webPathStepsFromProbes, webPathSummaryTone } from './webPathSteps.js'

const t = (key, opts) => {
  const map = {
    'webPath.staff': 'Staff PCs',
    'webPath.gateways': 'Gateways',
    'webPath.checks': 'Checks',
    'webPath.internet': 'Internet',
    'webPath.staffUnavailable': 'not available yet',
    'webPath.staffTrustCount': `${opts?.current} of ${opts?.total} trust cert`,
    'webPath.staffLoading': 'loading',
    'webPath.gatewaysUpHa': `${opts?.up} of ${opts?.total} up`,
    'webPath.gatewaysPartial': `${opts?.up} of ${opts?.total} up`,
    'webPath.checksKinds': 'Lists, categories, AI',
    'webPath.checksKindsNoAi': 'Lists, categories',
    'webPath.checksLatencyUnavailable': 'latency NA',
    'webPath.internetNotMeasured': 'not measured',
    'webPath.internetReachable': 'Reachable',
    'webPath.internetDegraded': 'Degraded',
  }
  return map[key] ?? key
}

describe('webPathStepsFromProbes', () => {
  it('marks gateways unhealthy when envoy is down', () => {
    const steps = webPathStepsFromProbes({
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'unhealthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      healthDetails: {
        'sidecar-a': { healthy: true },
        triton: { healthy: true },
      },
      trust: { state: 'loaded', current: 42, total: 44 },
      t,
    })
    expect(steps[1].variant).toBe('decided-block')
    expect(webPathSummaryTone(steps)).toBe('reduced')
  })

  it('uses trust-summary current/total for staff arch', () => {
    const steps = webPathStepsFromProbes({
      components: [],
      trust: { state: 'loaded', current: 42, total: 44 },
      t,
    })
    expect(steps[0].variant).toBe('timeout')
    expect(steps[0].note).toBe('42 of 44 trust cert')
  })

  it('does not claim staff path when trust data missing', () => {
    const steps = webPathStepsFromProbes({
      components: [],
      trust: { state: 'unavailable' },
      t,
    })
    expect(steps[0].variant).toBe('skipped')
    expect(steps[0].note).toBe('not available yet')
  })

  it('internet stays skipped without probe', () => {
    const steps = webPathStepsFromProbes({ components: [], t })
    expect(steps[3].variant).toBe('skipped')
    expect(steps[3].note).toBe('not measured')
  })

  it('summary stays clear when measured arches are green and internet is not measured', () => {
    const steps = webPathStepsFromProbes({
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      healthDetails: {
        'sidecar-a': { healthy: true },
        triton: { healthy: true },
      },
      trust: { state: 'loaded', current: 44, total: 44 },
      t,
    })
    expect(steps[3].variant).toBe('skipped')
    expect(webPathSummaryTone(steps)).toBe('clear')
  })

  it('summary stays clear when staff trust is unavailable but gateways and checks are healthy', () => {
    const steps = webPathStepsFromProbes({
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      healthDetails: {
        'sidecar-a': { healthy: true },
        triton: { healthy: true },
      },
      trust: { state: 'unavailable' },
      t,
    })
    expect(steps[0].variant).toBe('skipped')
    expect(webPathSummaryTone(steps)).toBe('clear')
  })

  it('leaves out the AI service when the edition has no ai-edge (Lite)', () => {
    const healthDetails = {
      'sidecar-a': { healthy: true },
      'sidecar-b': { healthy: true },
      triton: { healthy: false, message: 'connection refused' },
    }
    const withAi = webPathStepsFromProbes({ components: [], healthDetails, t })
    const lite = webPathStepsFromProbes({ components: [], healthDetails, aiOn: false, t })
    expect(withAi[2].variant).toBe('decided-block')
    expect(withAi[2].note).toContain('AI')
    expect(lite[2].variant).toBe('decided-allow')
    expect(lite[2].note).toContain('Lists, categories')
    expect(lite[2].note).not.toContain('AI')
  })
})
