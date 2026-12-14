import { describe, expect, it } from 'vitest'
import { gateStepsFromTraffic } from './gateStepsFromTraffic.js'

const t = (key, opts) => {
  if (key === 'gate.aiTimeout') return 'timeout'
  if (key === 'gate.aiScore') return `score:${opts?.score}`
  return key
}

describe('gateStepsFromTraffic', () => {
  it('maps blocklist on lists step', () => {
    const steps = gateStepsFromTraffic({ verdict: 'block', reason: 'blocklist' }, t)
    expect(steps[0].variant).toBe('decided-block')
    expect(steps[2].variant).toBe('passed')
  })

  it('uses timeout on AI and categories when triton_timeout', () => {
    const steps = gateStepsFromTraffic(
      { verdict: 'allow', reason: 'triton_timeout', triton_timeout: true },
      t,
    )
    expect(steps[1].variant).toBe('timeout')
    expect(steps[2].variant).toBe('timeout')
    expect(steps[2].note).toBe('timeout')
  })

  it('does not treat unrelated reason substrings as AI', () => {
    const steps = gateStepsFromTraffic({ verdict: 'allow', reason: 'email_domain' }, t)
    expect(steps[2].variant).toBe('passed')
  })

  it('marks AI decided when triton score present', () => {
    const steps = gateStepsFromTraffic({ verdict: 'block', reason: 'triton_block', final_score: 0.97 }, t)
    expect(steps[2].variant).toBe('decided-block')
    expect(steps[2].note).toBe('score:0.97')
  })

  it('does not mark AI from a bare score without ai_used (F-091)', () => {
    const steps = gateStepsFromTraffic(
      { verdict: 'block', reason: 'blocklisted', final_score: 1.0, decided_by: 'block_list', ai_used: false },
      t,
    )
    expect(steps[0].variant).toBe('decided-block')
    expect(steps[2].variant).toBe('passed')
  })
})

/** W2-PF10 (persona Samira, finding 21): the panel says what decided a row, never a contradiction. */
describe('gateStepsFromTraffic: cached and proxy decisions', () => {
  const tt = (key) => key

  it('a cached block of a block-listed site marks the lists gate, not "not on any list"', () => {
    const steps = gateStepsFromTraffic({ verdict: 'block', decided_by: 'l2_cache', cached_from: 'block_list' }, tt)
    expect(steps[0].variant).toBe('decided-block')
    expect(steps[0].note).toBe('gate.listsCached')
    expect(steps[3].variant).toBe('verdict-block')
  })

  it('a cached allow of an allow-listed site marks the lists gate allow', () => {
    const steps = gateStepsFromTraffic({ verdict: 'allow', decided_by: 'l2_cache', cached_from: 'allow_list' }, tt)
    expect(steps[0].variant).toBe('decided-allow')
  })

  it('a cached block of an earlier AI verdict marks the AI gate', () => {
    const steps = gateStepsFromTraffic({ verdict: 'block', decided_by: 'l2_cache', cached_from: 'ai' }, tt)
    expect(steps[0].variant).toBe('passed')
    expect(steps[2].variant).toBe('decided-block')
  })

  it('a cached row whose reason was not recorded claims no gate', () => {
    for (const verdict of ['block', 'allow']) {
      const steps = gateStepsFromTraffic({ verdict, decided_by: 'l2_cache' }, tt)
      expect(steps.slice(0, 3).map((s) => s.variant)).toEqual(['skipped', 'skipped', 'skipped'])
      expect(steps.slice(0, 3).map((s) => s.note)).toEqual(['gate.notRecorded', 'gate.notRecorded', 'gate.notRecorded'])
      expect(steps.map((s) => s.note)).not.toContain('gate.notOnLists')
    }
  })

  it('a proxy decision (refused connection, port, degraded) did not pass through the gates', () => {
    for (const row of [
      { verdict: 'block', decided_by: 'connect_policy', reason: 'IP address destination' },
      { verdict: 'allow', decided_by: 'connect_policy', reason: 'inspected' },
      { verdict: 'block', decided_by: 'port_refused' },
      { verdict: 'block', decided_by: 'degraded' },
    ]) {
      const steps = gateStepsFromTraffic(row, tt)
      expect(steps.slice(0, 3).map((s) => s.variant)).toEqual(['skipped', 'skipped', 'skipped'])
      expect(steps[0].note).toBe('gate.notChecked')
    }
  })

  it('an allowed tunnel to an allow-listed site marks the lists gate allow', () => {
    const steps = gateStepsFromTraffic({ verdict: 'allow', decided_by: 'connect_policy', reason: 'inspected; whitelist' }, tt)
    expect(steps[0].variant).toBe('decided-allow')
  })
})
