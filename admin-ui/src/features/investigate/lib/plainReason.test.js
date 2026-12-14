import { describe, expect, it } from 'vitest'
import { plainTrafficWhy } from './plainReason.js'

const t = (key, opts) => {
  const map = {
    'activity.why.allowList': 'Your allow list',
    'activity.why.blockList': 'Your block list',
    'activity.why.allowBloom': 'Probabilistic allow list',
    'activity.why.suffixAllow': 'Suffix allow',
    'activity.why.override': 'Override',
    'activity.why.aiScore': `AI · ${opts?.label} (${opts?.score})`,
    'activity.why.aiGeneric': 'AI check',
    'activity.why.raw': `Raw: ${opts?.reason}`,
    'activity.why.unknown': 'Unknown',
    'activity.why.blockDefault': 'Default block',
    'activity.why.allowDefault': 'Default allow',
  }
  return map[key] || key
}

describe('plainTrafficWhy', () => {
  it('maps whitelist to allow list', () => {
    expect(plainTrafficWhy({ reason: 'whitelist' }, t)).toBe('Your allow list')
  })

  it('uses decided_by block_list as Your block list', () => {
    expect(plainTrafficWhy({ decided_by: 'block_list', final_score: 1.0 }, t)).toBe('Your block list')
  })

  it('maps allow_bloom honestly (F-327)', () => {
    expect(plainTrafficWhy({ decided_by: 'allow_bloom', verdict: 'allow' }, t)).toBe(
      'Probabilistic allow list',
    )
  })

  it('does not infer AI from a score alone (F-091)', () => {
    expect(plainTrafficWhy({ reason: 'blocklisted', final_score: 1.0 }, t)).toBe('Your block list')
    expect(plainTrafficWhy({ decided_by: 'block_list', final_score: 1.0, ai_used: false }, t)).toBe(
      'Your block list',
    )
    expect(plainTrafficWhy({ final_score: 0.97 }, t)).not.toContain('0.97')
  })

  it('shows AI score only when ai_used is true', () => {
    expect(
      plainTrafficWhy({ decided_by: 'ai', ai_used: true, final_score: 0.97 }, t),
    ).toContain('0.97')
  })
})

/** W2-PF10 (persona Samira, finding 21): a row's why says what decided it. */
describe('plainTrafficWhy: cached and proxy decisions', () => {
  const tt = (key, opts) => (opts ? `${key}(${JSON.stringify(opts)})` : key)

  it('a cached decision repeats the reason it was cached for', () => {
    expect(plainTrafficWhy({ verdict: 'block', decided_by: 'l2_cache', cached_from: 'block_list' }, tt)).toBe(
      'activity.why.cached({"why":"activity.why.blockList"})',
    )
    expect(plainTrafficWhy({ verdict: 'allow', decided_by: 'l2_cache', cached_from: 'allow_list' }, tt)).toBe(
      'activity.why.cached({"why":"activity.why.allowList"})',
    )
  })

  it('a cached decision without its reason says so', () => {
    expect(plainTrafficWhy({ verdict: 'block', decided_by: 'l2_cache' }, tt)).toBe('activity.why.cachedUnknown')
  })

  it('a connection decision reads by its verdict: allowed is not "refused"', () => {
    expect(plainTrafficWhy({ verdict: 'allow', decided_by: 'connect_policy', reason: 'inspected' }, tt)).toBe(
      'activity.why.connectAllowed',
    )
    expect(plainTrafficWhy({ verdict: 'allow', decided_by: 'connect_policy', reason: 'inspected; whitelist' }, tt)).toBe(
      'activity.why.allowList',
    )
    expect(plainTrafficWhy({ verdict: 'block', decided_by: 'connect_policy', reason: 'IP address destination' }, tt)).toBe(
      'activity.why.connectPolicy',
    )
  })
})
