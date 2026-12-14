import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'
import { flagFindingSummary, flagReviewStatus, summarizeFlagMetrics } from './flagRow.js'

const t = i18n.getFixedT('en-US', 'dataleaks')

describe('flagFindingSummary', () => {
  it('uses masked sample count when present', () => {
    expect(flagFindingSummary({ masked_samples: ['a', 'b'], triggered_rule: 'PCI' }, t)).toContain(
      t('findingSampleCount', { count: 2 }),
    )
  })

  it('falls back to gap copy', () => {
    expect(flagFindingSummary({}, t)).toBe(t('findingGap'))
  })
})

describe('flagReviewStatus', () => {
  it('reads nested case envelope', () => {
    expect(flagReviewStatus({ case: { case_status: 'under_review' } })).toBe('under_review')
  })
})

describe('summarizeFlagMetrics', () => {
  it('counts open reviews', () => {
    const events = [
      { timestamp: new Date().toISOString(), case: { case_status: 'open' }, user_id: 'a' },
      { timestamp: new Date().toISOString(), case: { case_status: 'resolved' }, user_id: 'b' },
    ]
    expect(summarizeFlagMetrics(events).toReview).toBe(1)
  })

  it('prefers queue open count when supplied', () => {
    expect(summarizeFlagMetrics([], { queueOpenCount: 5 }).toReview).toBe(5)
  })
})
