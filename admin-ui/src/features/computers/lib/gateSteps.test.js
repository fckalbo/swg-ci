import { describe, expect, it } from 'vitest'
import { pcGateSteps } from './gateSteps.js'

const t = (key, opts) => {
  if (key === 'detail.gate.agentRunning') return `Running ${opts?.version}`
  if (key === 'detail.gate.proxyChangedUnknown') return 'Changed on PC'
  return key
}

describe('pcGateSteps', () => {
  it('marks proxy step when off path', () => {
    const steps = pcGateSteps({ status: 'active', bypass_alert: true, proxy_ok: false }, t)
    expect(steps[1].variant).toBe('decided-block')
    expect(steps[3].variant).toBe('skipped')
  })

  it('a PC that cannot reach :8443 marks the agent step and claims nothing about proxy or gateways (F-082)', () => {
    const steps = pcGateSteps(
      {
        status: 'active',
        bypass_alert: true,
        proxy_ok: false,
        telemetry: { bootstrap_only: true, proxy_ok: false },
      },
      t,
    )
    expect(steps[0].variant).toBe('timeout')
    expect(steps[0].note).toBe('detail.gate.agentNoControl')
    expect(steps[1].variant).toBe('skipped')
    expect(steps[1].note).toBe('detail.gate.proxyUnknown')
    expect(steps[3].variant).toBe('skipped')
    expect(steps[3].note).toBe('detail.gate.gatewaysUnknown')
  })

  it('passes when on path', () => {
    const steps = pcGateSteps(
      { status: 'active', proxy_ok: true, ca_trust: 'current', last_heartbeat: Date.now() },
      t,
    )
    expect(steps[0].variant).toBe('passed')
    expect(steps[1].variant).toBe('passed')
  })
})
