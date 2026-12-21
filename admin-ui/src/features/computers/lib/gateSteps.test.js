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

describe('pcGateSteps: agents that need an update or refuse orders (AG-07)', () => {
  it('does not show the agent as simply running, and says nothing about a refused proxy', () => {
    const steps = pcGateSteps(
      {
        status: 'active',
        proxy_ok: false,
        bypass_alert: true,
        protection_state: 'endpoint_only',
        appliance_pin: 'missing',
        needs_agent_update: true,
        refused: ['network:pin_lost'],
        last_heartbeat: Date.now(),
      },
      t,
    )
    expect(steps[0].variant).toBe('timeout')
    expect(steps[0].note).toBe('detail.gate.agentNeedsUpdate')
    expect(steps[1].variant).toBe('skipped')
    expect(steps[1].note).toBe('detail.gate.proxyRefused')
    expect(steps[3].variant).toBe('skipped')
  })

  it('a pinned agent refusing a package keeps its proxy gate', () => {
    const steps = pcGateSteps(
      {
        status: 'active',
        proxy_ok: true,
        appliance_pin: 'pinned',
        needs_agent_update: false,
        refused: ['software:chrome:bad_signature'],
        last_heartbeat: Date.now(),
      },
      t,
    )
    expect(steps[0].variant).toBe('timeout')
    expect(steps[0].note).toBe('detail.gate.agentRefusing')
    expect(steps[1].variant).toBe('passed')
  })
})

describe('pcGateSteps: no client gateway (round 2)', () => {
  it('says the appliance set no gateway, not that the PC was changed', () => {
    const steps = pcGateSteps({ status: 'active', proxy_ok: true, no_gateway: true, desired_proxy_mode: 'none', last_heartbeat: Date.now() }, t)
    expect(steps[1].variant).toBe('decided-block')
    expect(steps[1].note).toBe('detail.gate.proxyNoGateway')
  })
})
