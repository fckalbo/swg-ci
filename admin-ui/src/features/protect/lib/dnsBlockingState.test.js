import { describe, expect, it } from 'vitest'
import { dnsBlockingHonestState } from './dnsBlockingState.js'

describe('dnsBlockingHonestState', () => {
  it('never shows DNS blocking as live', () => {
    expect(dnsBlockingHonestState({ ff_dns_blocking_enabled: true }).showAsLive).toBe(false)
    expect(dnsBlockingHonestState({ configured: true }).showAsLive).toBe(false)
  })
})
