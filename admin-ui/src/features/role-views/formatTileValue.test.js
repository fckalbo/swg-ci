import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { allTiles } from './catalog.js'
import { API_RESPONSE_FIXTURES } from './apiResponseFixtures.js'
import { formatTileValue } from './formatTileValue.js'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..')

function t(key, opts = {}) {
  return `${key}:${JSON.stringify(opts)}`
}

function fileHasKey(rel, key) {
  const text = readFileSync(join(REPO_ROOT, rel), 'utf8')
  return text.includes(`"${key}"`) || text.includes(`'${key}'`)
}

describe('formatTileValue — real API shapes (W4-VIEWS r2)', () => {
  const measured = allTiles().filter((tile) => tile.api)

  it('has one API fixture per measured tile', () => {
    for (const tile of measured) {
      expect(API_RESPONSE_FIXTURES[tile.id], tile.id).toBeTruthy()
    }
  })

  for (const tile of measured) {
    it(`${tile.id}: fixture keys == keys the API returns (${API_RESPONSE_FIXTURES[tile.id]?.responseCite || '?'})`, () => {
      const fix = API_RESPONSE_FIXTURES[tile.id]
      expect(fix, tile.id).toBeTruthy()
      expect(Object.keys(fix.sample).sort(), tile.id).toEqual([...fix.keys].sort())

      const m = /^(.+\.py):(\d+)$/.exec(fix.responseCite)
      expect(m, fix.responseCite).toBeTruthy()
      const [, rel, lineStr] = m
      const abs = join(REPO_ROOT, rel)
      const lines = readFileSync(abs, 'utf8').split(/\r?\n/)
      const lineNo = Number(lineStr)
      expect(lineNo).toBeGreaterThan(0)
      expect(lineNo).toBeLessThanOrEqual(lines.length)
      const line = lines[lineNo - 1]
      // Response cite: the return (or the dict assignment immediately returned).
      expect(
        /^\s*return\b/.test(line) || /dict\[str,\s*Any\]\s*=\s*\{/.test(line) || /=\s*\{/.test(line),
        `${tile.id} responseCite ${fix.responseCite} is not a return/dict builder: ${line.trim()}`,
      ).toBe(true)

      const searchFiles = [rel, ...(fix.relatedFiles || [])]
      for (const key of fix.keys) {
        const hit = searchFiles.some((f) => fileHasKey(f, key))
        expect(hit, `${tile.id} key "${key}" not found in ${searchFiles.join(', ')}`).toBe(true)
      }
    })

    it(`${tile.id}: formatter reads the fixture without inventing placeholder numbers`, () => {
      const fix = API_RESPONSE_FIXTURES[tile.id]
      const value = formatTileValue(tile.id, fix.sample, t, { layout: 'ha' })
      expect(value, tile.id).toBeTruthy()
      expect(String(value), tile.id).not.toMatch(/999|TODO|placeholder|lorem/i)
    })
  }

  it('soc.dlp reads violations_intercepted (dlp_events.py:703), not total_events', () => {
    expect(formatTileValue('soc.dlp', { total_events: 99 }, t)).toBeNull()
    expect(formatTileValue('soc.dlp', { violations_intercepted: 3 }, t)).toContain('3')
  })

  it('noc.alerts sums open counts over all severities like the Bell (inbox.py:555-559)', () => {
    const v = formatTileValue('noc.alerts', { counts: { critical: 1, warning: 2, info: 3 }, available: true }, t)
    expect(v).toMatch(/alertsCritical.*"count":1/)
    const openOnly = formatTileValue('noc.alerts', { counts: { warning: 2, info: 3 }, available: true }, t)
    expect(openOnly).toMatch(/alertsOpen.*"count":5/)
    const fake = formatTileValue('noc.alerts', { counts: { open: 99, warning: 1 }, available: true }, t)
    expect(fake).toMatch(/alertsOpen.*"count":100/)
  })

  it.each(['noc.alerts', 'soc.alerts'])('%s never shows a count when the inbox is unavailable (inbox.py list_items)', (id) => {
    // available:false = the inbox store could not be read; counts:{} is not "0 open".
    const down = formatTileValue(id, { items: [], counts: {}, available: false }, t)
    expect(down).toMatch(/^tileValue\.unreachable:/)
    expect(down).not.toMatch(/alertsOpen|alertsCritical|"count"/)
    const downWithCounts = formatTileValue(id, { counts: { warning: 2 }, available: false }, t)
    expect(downWithCounts).toMatch(/^tileValue\.unreachable:/)
    expect(formatTileValue(id, { items: [], counts: { warning: 2, info: 1 }, available: true }, t)).toMatch(
      /alertsOpen.*"count":3/,
    )
    expect(formatTileValue(id, { items: [], counts: {}, available: true }, t)).toMatch(/alertsOpen.*"count":0/)
  })

  it('directory tiles read last_sync, not last_sync_at', () => {
    expect(formatTileValue('noc.directory', { last_sync_at: 'x' }, t)).toBeNull()
    expect(formatTileValue('noc.directory', { last_sync: '2026-12-15T12:00:00Z' }, t)).toMatch(/lastSync/)
    expect(formatTileValue('systems.directory', { last_sync: '2026-12-15T12:00:00Z' }, t)).toMatch(/lastSync/)
  })

  it('gateway totals use edition-aware gatewaySyncState, never a fixed 3', () => {
    const components = [
      { id: 'envoy_a', status: 'healthy' },
      { id: 'envoy_b', status: 'healthy' },
      { id: 'haproxy', status: 'healthy' },
    ]
    const ha = formatTileValue('noc.gateways', { components }, t, { layout: 'ha' })
    expect(ha).toMatch(/"up":2.*"total":2|"total":2.*"up":2/)
    const lite = formatTileValue('noc.gateways', { components }, t, { layout: 'lite' })
    expect(lite).toMatch(/"total":1/)
    expect(lite).not.toMatch(/"total":3/)
  })

  it('manager.cases counts only status=open', () => {
    const v = formatTileValue(
      'manager.cases',
      {
        items: [
          { case_id: 'a', status: 'open' },
          { case_id: 'b', status: 'resolved' },
          { case_id: 'c', status: 'open' },
        ],
        count: 3,
      },
      t,
    )
    expect(v).toMatch(/"count":2/)
  })

  // W8C-4 round 4 (review P3): the four carried tiles that were "not measured" on /views.
  it('soc.riskyPeople shows the top daily code and its blocks, never a name; no rows is "none", not a gap', () => {
    const v = formatTileValue('soc.riskyPeople', { items: [{ code: 'U-7Q2K', count: 12 }, { code: 'U-AB12', count: 3 }], unattributed_blocks: 0 }, t)
    expect(v).toMatch(/^tileValue\.topSubject:/)
    expect(v).toMatch(/"code":"U-7Q2K"/)
    expect(v).toMatch(/"count":12/)
    expect(formatTileValue('soc.riskyPeople', { items: [] }, t)).toMatch(/^tileValue\.subjectsNone:/)
    expect(formatTileValue('soc.riskyPeople', { detail: 'x' }, t)).toBeNull()
  })

  it('systems.cpuRamDisk shows measured disk use and says CPU / RAM are not measured; no volume is never 0 %', () => {
    const v = formatTileValue('systems.cpuRamDisk', { source: 'host', used_percent: 42, volumes: [{ name: 'root', used_percent: 42 }], by_category: {} }, t)
    expect(v).toMatch(/^tileValue\.diskCpuRamNotMeasured:/)
    expect(v).toMatch(/"percent":42/)
    expect(formatTileValue('systems.cpuRamDisk', { source: 'host', used_percent: 0, volumes: [], by_category: {} }, t)).toBeNull()
    expect(formatTileValue('systems.cpuRamDisk', { source: 'host', alert: 'unknown', used_percent: 10, volumes: [{ name: 'root' }], by_category: {} }, t)).toBeNull()
  })

  it('technician.agent shows PCs on the path of the live total; no PC is "no PCs", missing health is a gap', () => {
    const v = formatTileValue('technician.agent', { health: { total: 10, onPath: 8, silent: 2 } }, t)
    expect(v).toMatch(/^tileValue\.pcsOnPath:/)
    expect(v).toMatch(/"onPath":8/)
    expect(v).toMatch(/"total":10/)
    expect(formatTileValue('technician.agent', { health: { total: 0, onPath: 0 } }, t)).toMatch(/^tileValue\.noPcs:/)
    expect(formatTileValue('technician.agent', { items: [] }, t)).toBeNull()
  })

  it('technician.appeals counts the pending list; no list is a gap (never "0"); a full page says "50 or more"', () => {
    expect(formatTileValue('technician.appeals', { appeals: [{}, {}], total: 2 }, t)).toMatch(/^tileValue\.appeals:.*"count":2/)
    expect(formatTileValue('technician.appeals', { detail: 'x' }, t)).toBeNull()
    const full = formatTileValue('technician.appeals', { appeals: Array.from({ length: 50 }, () => ({})), total: 50, total_count: 73 }, t)
    expect(full).toMatch(/^tileValue\.appeals:.*"count":73/)
  })
})
