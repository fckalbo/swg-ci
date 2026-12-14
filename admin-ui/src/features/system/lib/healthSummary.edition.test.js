import { describe, expect, it } from 'vitest'
import { summarizeServices, summarizeSystemHealth } from './healthSummary.js'

describe('summarizeSystemHealth edition honesty', () => {
  it('treats not_in_edition like idle, not a Problem', () => {
    const data = {
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'triton', status: 'not_in_edition' },
        { id: 'clamav', status: 'not_in_edition' },
        { id: 'dlp_worker', status: 'not_in_edition' },
      ],
    }
    const s = summarizeSystemHealth(data)
    expect(s.unhealthy).toBe(0)
    expect(s.tone).toBe('ok')
  })

  it('summarizeServices shows Off for not_in_edition-only groups', () => {
    const [ai] = summarizeServices({
      components: [{ id: 'triton', status: 'not_in_edition' }, { id: 'milvus', status: 'not_in_edition' }],
    })
    expect(ai.state).toBe('Off')
    expect(ai.tone).toBe('off')
  })

  it('proxy_down is a bad web-filtering state', () => {
    const [web] = summarizeServices({
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'unhealthy' },
        { id: 'proxy', status: 'proxy_down' },
      ],
    })
    expect(web.tone === 'bad' || web.tone === 'warn').toBe(true)
  })
})
