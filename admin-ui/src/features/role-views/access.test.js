import { describe, expect, it } from 'vitest'
import { defaultViewForAuth, tilesForView, viewsForAuth } from './access.js'

const auditor = {
  roles: ['auditor'],
  canAuditRead: true,
  canPolicyEdit: false,
  isAdmin: false,
  isSocAnalyst: false,
}

const soc = {
  roles: ['soc_analyst'],
  canAuditRead: false,
  canPolicyEdit: false,
  isAdmin: false,
  isSocAnalyst: true,
  canSocRead: true,
}

const admin = {
  roles: ['admin'],
  canAuditRead: true,
  canPolicyEdit: true,
  isAdmin: true,
  isSocAnalyst: false,
}

const helpdesk = {
  roles: ['helpdesk'],
  isHelpdesk: true,
  canAuditRead: false,
  isAdmin: false,
  isSocAnalyst: false,
}

const policyOnly = {
  roles: ['policy_editor'],
  canAuditRead: false,
  canPolicyEdit: true,
  isAdmin: false,
  isSocAnalyst: false,
}

describe('W4-VIEWS access', () => {
  it('offers NOC + auditor views to an auditor', () => {
    expect(viewsForAuth(auditor).sort()).toEqual(['auditor', 'noc'].sort())
    expect(defaultViewForAuth(auditor)).toBe('auditor')
  })

  it('offers only SOC to a soc_analyst', () => {
    expect(viewsForAuth(soc)).toEqual(['soc'])
    expect(defaultViewForAuth(soc)).toBe('soc')
  })

  it('offers systems (default) plus switchable views to an admin', () => {
    const views = viewsForAuth(admin)
    expect(views).toEqual(expect.arrayContaining(['noc', 'soc', 'systems', 'auditor', 'manager']))
    expect(views).not.toContain('technician')
    expect(defaultViewForAuth(admin)).toBe('systems')
  })

  it('offers technician only when helpdesk is present', () => {
    expect(viewsForAuth(helpdesk)).toEqual(['technician'])
    expect(defaultViewForAuth(helpdesk)).toBe('technician')
  })

  it('gives policy_editor alone no role landing view', () => {
    expect(viewsForAuth(policyOnly)).toEqual([])
    expect(defaultViewForAuth(policyOnly)).toBeNull()
  })

  it('honours a stored preference when still allowed', () => {
    expect(defaultViewForAuth(admin, 'noc')).toBe('noc')
    expect(defaultViewForAuth(soc, 'systems')).toBe('soc')
  })

  it('hides admin-gated tiles from soc_analyst; scoped alerts are measured; notMeasured tiles stay', () => {
    const tiles = tilesForView(soc, 'soc')
    const ids = tiles.map((t) => t.id)
    expect(ids).toContain('soc.cases')
    expect(ids).toContain('soc.dlp')
    expect(ids).toContain('soc.blocks')
    expect(ids).not.toContain('soc.siem')
    // W8C-1: the inbox is require_role("console") and scoped to soc's categories on the server.
    expect(ids).toContain('soc.alerts')
    expect(tiles.find((t) => t.id === 'soc.alerts')?.notMeasured).toBeUndefined()
    expect(tiles.find((t) => t.id === 'soc.alerts')?.api?.gate).toBe('console')
    expect(ids).toContain('soc.phish')
    expect(tiles.find((t) => t.id === 'soc.phish')?.notMeasured).toBeTruthy()
  })

  it('does not enable auditor-gated NOC traffic for a role that fails the gate', () => {
    // soc is not offered the noc view; if forced, auditor-gated tiles must drop.
    const tiles = tilesForView(soc, 'noc')
    expect(tiles.some((t) => t.id === 'noc.traffic')).toBe(false)
    expect(tiles.some((t) => t.id === 'noc.gateways')).toBe(true)
  })
})
