import { describe, expect, it } from 'vitest'

import { HEALTH_ITEMS, LIMITS, ROLE_DEFAULTS, WIDGETS, offerableWidgets, widgetById } from './registry.js'

describe('dashboard widget registry (W8C-2)', () => {
  it('has unique ids and valid sizes', () => {
    const ids = WIDGETS.map((w) => w.id)
    expect(new Set(ids).size).toBe(ids.length)
    for (const w of WIDGETS) {
      expect(w.sizes.length).toBeGreaterThan(0)
      expect(w.sizes).toContain(w.defaultSize)
      for (const s of w.sizes) expect(['S', 'M', 'L']).toContain(s)
    }
  })

  it('never offers a not-measured widget', () => {
    const offered = offerableWidgets().map((w) => w.id)
    for (const id of ['trend.latency', 'top.apps']) {
      expect(widgetById(id)?.notMeasured).toBeTruthy()
      expect(offered).not.toContain(id)
    }
    expect(offered).toContain('kpi.requests')
    // W8C-4 round 2: measured via top-subjects (pseudonym codes only).
    expect(offered).toContain('top.users')
  })

  it('uses static catalog previews only (R14)', () => {
    for (const w of WIDGETS) expect(w.preview).toBe('static')
  })

  it('names the read and the gate of every offered widget', () => {
    for (const w of offerableWidgets()) {
      expect(w.route).toMatch(/^GET \//)
      expect(w.gate).toBeTruthy()
    }
    expect(widgetById('dlp.flags')).toMatchObject({ gate: 'soc_reader', module: 'dlp', licence: 'dlp_scanning' })
    expect(widgetById('rbi.sessions')).toMatchObject({ gate: 'admin_or_soc', module: 'rbi' })
  })

  it('keeps role defaults and the health strip on known ids', () => {
    for (const items of Object.values(ROLE_DEFAULTS)) {
      for (const [id, size] of items) expect(widgetById(id)?.sizes).toContain(size)
    }
    expect(HEALTH_ITEMS.map((h) => h.id)).toContain('upstream')
    expect(LIMITS).toEqual({ maxDashboards: 3, maxWidgetsPerDashboard: 24, maxBodyBytes: 16384 })
  })
})
