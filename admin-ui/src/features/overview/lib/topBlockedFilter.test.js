import { describe, expect, it } from 'vitest'
import { filterManagementFromTopBlocked } from './topBlockedFilter.js'

describe('filterManagementFromTopBlocked', () => {
  it('drops management Admin UI host and keeps employee domains', () => {
    const out = filterManagementFromTopBlocked(
      [
        { domain: '192.168.122.78:8080', count: 3 },
        { domain: 'evil.example', count: 9 },
        { domain: '192.168.122.78', count: 1 },
      ],
      { managementHost: '192.168.122.78', managementPort: 8080 },
    )
    expect(out.map((r) => r.domain)).toEqual(['evil.example'])
  })

  it('handles empty / missing lists', () => {
    expect(filterManagementFromTopBlocked(null, { managementHost: '192.168.122.78' })).toEqual([])
    expect(filterManagementFromTopBlocked([], { managementHost: '192.168.122.78' })).toEqual([])
  })
})
