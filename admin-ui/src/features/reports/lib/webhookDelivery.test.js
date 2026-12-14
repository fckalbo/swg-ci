import { describe, expect, it } from 'vitest'
import { mapCaseWebhookEvent } from './webhookDelivery.js'

describe('mapCaseWebhookEvent', () => {
  it('maps API events to plain words', () => {
    expect(mapCaseWebhookEvent('case.created')).toBe('opened')
    expect(mapCaseWebhookEvent('case.escalated')).toBe('escalated')
    expect(mapCaseWebhookEvent('custom')).toBe('custom')
  })
})
