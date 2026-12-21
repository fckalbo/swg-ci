import { describe, expect, it } from 'vitest'
import { authSatisfiesGate } from './access.js'
import { allTiles } from './catalog.js'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'

function roleFlags(role) {
  return { ...roleFlagsFromRoles([role]), roles: [role] }
}

/**
 * Guard (W8C-4 round 2): the client knows every gate the catalog cites. An unknown gate makes
 * authSatisfiesGate answer false, which would hide a measured tile from every role without a word.
 * The server side of the same check (path mounted, gate real) is sidecar/tests/test_w8c_ui_api_paths_mounted.py.
 */
const SUPERADMIN = { roles: ['superadmin'], isSuperadmin: true, isAdmin: true, canAuditRead: true, canPolicyEdit: true }

describe('role-view tile gates', () => {
  it('superadmin passes every gate the catalog cites', () => {
    for (const tile of allTiles()) {
      if (!tile.api) continue
      expect(authSatisfiesGate(SUPERADMIN, tile.api.gate), `${tile.id}: ${tile.api.gate}`).toBe(true)
    }
  })

  it('activity_read (server rbac) admits soc_analyst and helpdesk, not a role-less session', () => {
    expect(authSatisfiesGate({ roles: ['soc_analyst'], isSocAnalyst: true }, 'activity_read')).toBe(true)
    expect(authSatisfiesGate({ roles: ['helpdesk'], isHelpdesk: true }, 'activity_read')).toBe(true)
    expect(authSatisfiesGate({ roles: ['auditor'], canAuditRead: true }, 'activity_read')).toBe(true)
    expect(authSatisfiesGate({ roles: [] }, 'activity_read')).toBe(false)
  })

  it('systems.backups reads the backup list the sidecar really serves', () => {
    const tile = allTiles().find((t) => t.id === 'systems.backups')
    expect(tile.api).toMatchObject({ route: 'GET /api/backups', gate: 'superadmin' })
  })

  // rbac.py: endpoint_reader = elevated | auditor | helpdesk; appeals_read = elevated | auditor | policy_editor | helpdesk.
  it.each([
    ['endpoint_reader', ['superadmin', 'admin', 'auditor', 'helpdesk'], ['policy_editor', 'soc_analyst']],
    ['appeals_read', ['superadmin', 'admin', 'auditor', 'policy_editor', 'helpdesk'], ['soc_analyst']],
  ])('%s admits exactly the roles the server admits', (gate, yes, no) => {
    for (const role of yes) expect(authSatisfiesGate(roleFlags(role), gate), `${gate} ${role}`).toBe(true)
    for (const role of no) expect(authSatisfiesGate(roleFlags(role), gate), `${gate} ${role}`).toBe(false)
    expect(authSatisfiesGate({ roles: [] }, gate)).toBe(false)
  })
})
