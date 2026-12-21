import { describe, expect, it } from 'vitest'
import {
  activeDashboard,
  addWidget,
  gridSpanClass,
  moveWidget,
  refusalsFrom,
  removeWidget,
  resizeWidget,
  toPutBody,
} from './layoutModel.js'

const LAYOUT = {
  version: 1,
  source: 'role',
  role: 'admin',
  active: 'main',
  dashboards: [
    {
      id: 'main',
      name: '',
      widgets: [
        { id: 'alerts.open', size: 'S', order: 0, state: 'available' },
        { id: 'kpi.requests', size: 'S', order: 1, state: 'available' },
        { id: 'dlp.flags', size: 'M', order: 2, state: 'licence-needed', licence: 'dlp_scanning' },
      ],
    },
    { id: 'morning', name: 'Morning check', widgets: [{ id: 'health.strip', size: 'L', order: 0, state: 'available' }] },
  ],
  health_strip: [],
  limits: { max_dashboards: 3, max_widgets_per_dashboard: 24, max_body_bytes: 16384 },
}

const ids = (ws) => ws.map((w) => w.id)

describe('layout model (W8C-4 over the W8C-2 store)', () => {
  it('finds the active dashboard', () => {
    expect(activeDashboard(LAYOUT).id).toBe('main')
    expect(activeDashboard({ ...LAYOUT, active: 'nope' }).id).toBe('main')
  })

  it('moves a widget by one and clamps at the ends', () => {
    const ws = activeDashboard(LAYOUT).widgets
    expect(ids(moveWidget(ws, 0, 1))).toEqual(['kpi.requests', 'alerts.open', 'dlp.flags'])
    expect(ids(moveWidget(ws, 0, -1))).toEqual(ids(ws))
    expect(ids(moveWidget(ws, 2, 5))).toEqual(ids(ws))
  })

  it('resizes only to a size the widget allows', () => {
    const ws = activeDashboard(LAYOUT).widgets
    expect(resizeWidget(ws, 'kpi.requests', 'M').find((w) => w.id === 'kpi.requests').size).toBe('M')
    // kpi.requests allows S and M only (registry)
    expect(resizeWidget(ws, 'kpi.requests', 'L').find((w) => w.id === 'kpi.requests').size).toBe('S')
  })

  it('removes a widget', () => {
    expect(ids(removeWidget(activeDashboard(LAYOUT).widgets, 'alerts.open'))).toEqual(['kpi.requests', 'dlp.flags'])
  })

  it('adds a catalog widget at its default size, once, within the limit', () => {
    const ws = activeDashboard(LAYOUT).widgets
    const entry = { id: 'top.blockedSites', sizes: ['M', 'L'], defaultSize: 'M', licence_needed: false }
    const next = addWidget(ws, entry, 24)
    expect(next[next.length - 1]).toMatchObject({ id: 'top.blockedSites', size: 'M', state: 'available' })
    expect(addWidget(next, entry, 24)).toBe(next)
    expect(addWidget(ws, entry, 3)).toBe(ws)
    // A licence-needed catalog entry is never newly added (the server would refuse it).
    expect(addWidget(ws, { ...entry, licence_needed: true }, 24)).toBe(ws)
  })

  it('PUT body carries ids, sizes and order only, never data or state', () => {
    const draft = moveWidget(activeDashboard(LAYOUT).widgets, 0, 1)
    const body = toPutBody(LAYOUT, draft)
    expect(body).toEqual({
      version: 1,
      active: 'main',
      dashboards: [
        {
          id: 'main',
          name: '',
          widgets: [
            { id: 'kpi.requests', size: 'S', order: 0 },
            { id: 'alerts.open', size: 'S', order: 1 },
            { id: 'dlp.flags', size: 'M', order: 2 },
          ],
        },
        { id: 'morning', name: 'Morning check', widgets: [{ id: 'health.strip', size: 'L', order: 0 }] },
      ],
    })
  })

  it('reads the server refusal list from a 422', () => {
    const err = {
      response: { status: 422, data: { detail: { code: 'widget_refused', widgets: [{ id: 'gauge.licence', reason: 'forbidden' }] } } },
    }
    expect(refusalsFrom(err)).toEqual([{ id: 'gauge.licence', reason: 'forbidden' }])
    expect(refusalsFrom({ response: { status: 500, data: {} } })).toBeNull()
  })

  it('maps sizes to the 12-column grid (S=3, M=6, L=12)', () => {
    expect(gridSpanClass('S')).toMatch(/lg:col-span-3/)
    expect(gridSpanClass('M')).toMatch(/md:col-span-6/)
    expect(gridSpanClass('L')).toMatch(/col-span-12/)
  })
})
