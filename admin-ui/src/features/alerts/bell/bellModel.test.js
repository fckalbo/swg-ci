import { describe, expect, it } from 'vitest'
import {
  GROUP_ORDER,
  bellBadge,
  canSnooze,
  groupItems,
  itemLink,
  matchesFilter,
  panelState,
  sourceFilters,
} from './bellModel.js'

const summary = (open, extra = {}) => ({
  available: true,
  as_of: '2026-12-21T14:01:00Z',
  stale: false,
  scope: 'all',
  counts: { open, badge: (open.critical || 0) + (open.warning || 0), acked: 0, by_category: {} },
  mine: { unread: 0, snoozed: 0 },
  top: [],
  unchecked_checks: [],
  ...extra,
})

describe('bell badge (spec §0.4: open problems = warning + critical; info = dot)', () => {
  it('has no badge and no dot at 0', () => {
    expect(bellBadge(summary({ critical: 0, warning: 0, info: 0 }))).toEqual({
      available: true,
      count: 0,
      tone: null,
      dot: false,
    })
  })

  it('shows only a dot, never a number, for info alone', () => {
    const b = bellBadge(summary({ critical: 0, warning: 0, info: 3 }))
    expect(b.count).toBe(0)
    expect(b.dot).toBe(true)
    expect(b.tone).toBeNull()
  })

  it('counts warning + critical and takes the worst severity as tone', () => {
    expect(bellBadge(summary({ critical: 1, warning: 4, info: 2 }))).toMatchObject({ count: 5, tone: 'critical' })
    expect(bellBadge(summary({ critical: 0, warning: 2, info: 9 }))).toMatchObject({ count: 2, tone: 'warning' })
  })

  it('shows no number when the store is down (counts null), never a fake zero', () => {
    const b = bellBadge({ available: false, counts: null, top: [], unchecked_checks: [] })
    expect(b).toEqual({ available: false, count: null, tone: null, dot: false })
    expect(bellBadge(undefined)).toEqual({ available: false, count: null, tone: null, dot: false })
  })
})

describe('bell groups (spec §3.4)', () => {
  const items = [
    { id: 'i1', severity: 'info', state: 'open' },
    { id: 'w1', severity: 'warning', state: 'open' },
    { id: 'h1', severity: 'critical', state: 'acknowledged', acked_by: 'sara' },
    { id: 'c1', severity: 'critical', state: 'open' },
    { id: 'r1', severity: 'warning', state: 'resolved' },
  ]

  it('orders groups critical, warning, info, being handled, fixed recently', () => {
    expect(GROUP_ORDER).toEqual(['critical', 'warning', 'info', 'handled', 'resolved'])
    const groups = groupItems(items, 'all')
    expect(groups.map((g) => g.group)).toEqual(['critical', 'warning', 'info', 'handled', 'resolved'])
    expect(groups[0].items.map((i) => i.id)).toEqual(['c1'])
    expect(groups[3].items.map((i) => i.id)).toEqual(['h1'])
  })

  it('drops empty groups', () => {
    expect(groupItems([{ id: 'w', severity: 'warning', state: 'open' }], 'all').map((g) => g.group)).toEqual(['warning'])
  })
})

describe('source filters come from the server scope (no client role list)', () => {
  it('offers every chip for a full scope', () => {
    expect(sourceFilters('all').map((f) => f.id)).toEqual(['all', 'system', 'security', 'dlp', 'licence', 'devices'])
  })

  it('offers only the scoped chips for a security analyst scope', () => {
    expect(sourceFilters(['dlp', 'security']).map((f) => f.id)).toEqual(['all', 'security', 'dlp'])
  })

  it('narrows rows by category', () => {
    expect(matchesFilter({ category: 'dlp' }, 'dlp')).toBe(true)
    expect(matchesFilter({ category: 'system' }, 'dlp')).toBe(false)
    expect(matchesFilter({ category: 'identity' }, 'all')).toBe(true)
  })
})

describe('snooze mirrors the server refusal (personal.snooze_refusal)', () => {
  it('refuses System category and system / settings sources', () => {
    expect(canSnooze({ category: 'system', source: 'alertmanager' })).toBe(false)
    expect(canSnooze({ category: 'security', source: 'settings' })).toBe(false)
    expect(canSnooze({ category: 'security', source: 'system' })).toBe(false)
    expect(canSnooze({ category: 'dlp', source: 'dlp' })).toBe(true)
  })
})

describe('panel state', () => {
  it('is loading before the first answer', () => {
    expect(panelState({ summary: undefined, isError: false, isLoading: true, items: [] })).toBe('loading')
  })
  it('is store-down when the server says unavailable or the read fails', () => {
    expect(panelState({ summary: { available: false }, isError: false, isLoading: false, items: [] })).toBe('store-down')
    expect(panelState({ summary: undefined, isError: true, isLoading: false, items: [] })).toBe('store-down')
  })
  it('is empty only when the inbox answered with nothing', () => {
    expect(panelState({ summary: summary({ critical: 0, warning: 0, info: 0 }), isError: false, isLoading: false, items: [] })).toBe('empty')
    expect(
      panelState({ summary: summary({ critical: 1, warning: 0, info: 0 }), isError: false, isLoading: false, items: [{ id: 'x' }] }),
    ).toBe('default')
  })
})

describe('deep link', () => {
  it('points at the alerts page item', () => {
    expect(itemLink('am:Disk/1')).toBe('/alerts?item=am%3ADisk%2F1')
  })
})
