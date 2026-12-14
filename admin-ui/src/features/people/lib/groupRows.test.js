import { describe, expect, it } from 'vitest'
import { buildGroupRows, filterGroupRows } from './groupRows.js'

describe('buildGroupRows', () => {
  it('merges AD and local groups', () => {
    const rows = buildGroupRows({
      ad_groups: [{ sid: 'S-1', cn: 'Admins' }],
      local_groups: [{ group_id: 'l1', name: 'Ops', members_users: ['a@x'] }],
    })
    expect(rows).toHaveLength(2)
    expect(rows[0].source).toBe('ad')
    expect(rows[1].members).toBe(1)
  })
})

describe('filterGroupRows', () => {
  it('filters by source and search', () => {
    const rows = [
      { source: 'local', name: 'Beta' },
      { source: 'ad', name: 'Alpha' },
    ]
    expect(filterGroupRows(rows, { sourceFilter: 'local', search: 'be' })).toHaveLength(1)
  })
})
