import { describe, expect, it } from 'vitest'
import { allTiles, ROLE_VIEW_IDS, ROLE_VIEWS } from './catalog.js'

describe('W4-VIEWS catalog', () => {
  it('defines the six role landing views from Additions B', () => {
    expect(ROLE_VIEW_IDS).toEqual(['noc', 'soc', 'systems', 'auditor', 'technician', 'manager'])
    for (const id of ROLE_VIEW_IDS) {
      expect(ROLE_VIEWS[id]?.id).toBe(id)
      expect(ROLE_VIEWS[id].tiles.length).toBeGreaterThan(0)
    }
  })

  it('marks NOC as wallboard mode', () => {
    expect(ROLE_VIEWS.noc.wallboard).toBe(true)
  })

  it('maps every tile to an API cite or an explicit notMeasured reason', () => {
    for (const tile of allTiles()) {
      if (tile.api) {
        expect(tile.api.route, tile.id).toMatch(/^(GET|POST) /)
        expect(tile.api.cite, tile.id).toMatch(/^sidecar\/.+\.py:\d+$/)
        expect(tile.api.gate, tile.id).toBeTruthy()
        expect(tile.notMeasured, tile.id).toBeUndefined()
      } else {
        expect(String(tile.notMeasured || '').length, tile.id).toBeGreaterThan(10)
      }
      expect(tile.href, tile.id).toMatch(/^\//)
    }
  })

  it('SOC cases tile is measured (case scaffolding API exists)', () => {
    const cases = ROLE_VIEWS.soc.tiles.find((t) => t.id === 'soc.cases')
    expect(cases?.api?.route).toBe('GET /api/v1/cases')
    expect(cases?.api?.cite).toBe('sidecar/app/correlation/routes.py:57')
  })

  it('manager open cases filters status=open; topBlocked is sites not categories', () => {
    const cases = ROLE_VIEWS.manager.tiles.find((t) => t.id === 'manager.cases')
    expect(cases?.api?.route).toBe('GET /api/v1/cases?status=open')
    const top = ROLE_VIEWS.manager.tiles.find((t) => t.id === 'manager.topBlocked')
    expect(top?.api?.route).toBe('GET /api/dashboard/top-blocked-domains')
  })
})
