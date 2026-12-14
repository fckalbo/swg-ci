import { describe, expect, it } from 'vitest'
import { summarizeServices } from '@/features/system/lib/healthSummary.js'

const c = (id, status = 'healthy') => ({ id, name: id, status })

describe('summarizeServices', () => {
  it('rolls components into plain services in a fixed order', () => {
    const rows = summarizeServices({ components: [c('goblin'), c('haproxy'), c('sidecar_a'), c('triton')] })
    expect(rows.map((r) => r.id)).toEqual(['web', 'ai', 'rbi'])
    expect(rows[0].parts.map((p) => p.name)).toEqual(['haproxy', 'sidecar_a'])
  })

  it('one redundant copy down = working, reduced redundancy (warn)', () => {
    const [web] = summarizeServices({ components: [c('envoy_a'), c('envoy_b', 'unhealthy')] })
    expect(web.tone).toBe('warn')
    expect(web.state).toBe('Working, reduced redundancy')
  })

  it('all copies down = down; single component down = needs attention', () => {
    const rows = summarizeServices({ components: [c('envoy_a', 'unhealthy'), c('envoy_b', 'unhealthy'), c('goblin', 'unhealthy')] })
    expect(rows.find((r) => r.id === 'web').tone).toBe('bad')
    expect(rows.find((r) => r.id === 'rbi').state).toBe('Down')
  })

  it('features switched off show as Off, not as a problem', () => {
    const [dns] = summarizeServices({ components: [c('blocky', 'not_configured')] })
    expect(dns.tone).toBe('off')
  })

  it('unknown components land in Other instead of disappearing', () => {
    const rows = summarizeServices({ components: [c('new_thing')] })
    expect(rows).toHaveLength(1)
    expect(rows[0].id).toBe('other')
  })
})
