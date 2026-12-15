import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { allTiles } from './catalog.js'
import { API_RESPONSE_FIXTURES } from './apiResponseFixtures.js'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..')

describe('W4-VIEWS tile → API mapping', () => {
  it('every measured tile cite points at an existing sidecar line', () => {
    for (const tile of allTiles()) {
      if (!tile.api) continue
      const m = /^(.+\.py):(\d+)$/.exec(tile.api.cite)
      expect(m, tile.id).toBeTruthy()
      const [, rel, lineStr] = m
      const abs = join(REPO_ROOT, rel)
      const lines = readFileSync(abs, 'utf8').split(/\r?\n/)
      const lineNo = Number(lineStr)
      expect(lineNo, tile.id).toBeGreaterThan(0)
      expect(lineNo, tile.id).toBeLessThanOrEqual(lines.length)
      const line = lines[lineNo - 1]
      expect(line.trim().length, `${tile.id} empty line ${tile.api.cite}`).toBeGreaterThan(0)
      // Def, router decorator, or the return that builds the response body.
      const nearby = `${line}\n${lines[lineNo] || ''}\n${lines[lineNo - 2] || ''}`
      expect(
        /def |@router\.|async def |^\s*return\b/m.test(nearby),
        `${tile.id} cite ${tile.api.cite} is not a def/router/return: ${line.trim()}`,
      ).toBe(true)
    }
  })

  it('lists notMeasured reasons for every honesty gap tile', () => {
    const gaps = allTiles().filter((t) => t.notMeasured)
    expect(gaps.length).toBeGreaterThan(5)
    for (const tile of gaps) {
      expect(tile.notMeasured).not.toMatch(/TODO|TBD|lorem|999|placeholder/i)
    }
  })

  it('catalog cite for DLP/alerts/cases matches the response-building fixture cite', () => {
    expect(allTiles().find((t) => t.id === 'soc.dlp')?.api?.cite).toBe(
      API_RESPONSE_FIXTURES['soc.dlp'].responseCite,
    )
    expect(allTiles().find((t) => t.id === 'noc.alerts')?.api?.cite).toBe(
      API_RESPONSE_FIXTURES['noc.alerts'].responseCite,
    )
    expect(allTiles().find((t) => t.id === 'manager.cases')?.api?.cite).toBe(
      API_RESPONSE_FIXTURES['manager.cases'].responseCite,
    )
  })
})
