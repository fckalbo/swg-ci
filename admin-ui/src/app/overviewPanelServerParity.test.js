/**
 * W6F-P4 (review P3): the Overview panels systemHealth, latestBlocks and appeals are offered to exactly the
 * console roles their server gate admits: no wider, no narrower.
 *
 * SERVER_ADMITS mirrors sidecar/app/rbac.py principal_has_required_role for the gates these panels cite:
 * - get_admin_identity (GET /api/dashboard/system-health, metrics_api.py:2347): any signed-in console session; the console signs in only
 *   auth.CONSOLE_ROLES (auth.py:307).
 * - activity_read (rbac.py:57-58): elevated | auditor | policy_editor | soc_analyst | helpdesk.
 * - appeals_read (rbac.py:61-62): elevated | auditor | policy_editor | helpdesk.
 * Elevated is admin | superadmin (rbac.py:37).
 *
 * CTO ruling C-2 (stands): policy_editor alone stays off investigate traffic everywhere in the console, so
 * latestBlocks is activity_read minus a session whose only activity_read role is policy_editor.
 */
import { describe, expect, it } from 'vitest'
import { roleFlagsFromRoles } from './consoleRoles.js'
import { overviewPanelAccess, OVERVIEW_PANEL_SERVER } from './overviewPanelAccess.js'

const CONSOLE_ROLES = ['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk']
const ELEVATED = new Set(['superadmin', 'admin'])

/** @type {Record<string, (roles: Set<string>) => boolean>} */
const SERVER_ADMITS = {
  get_admin_identity: (roles) => CONSOLE_ROLES.some((r) => roles.has(r)),
  activity_read: (roles) =>
    [...roles].some((r) => ELEVATED.has(r)) ||
    ['auditor', 'policy_editor', 'soc_analyst', 'helpdesk'].some((r) => roles.has(r)),
  appeals_read: (roles) =>
    [...roles].some((r) => ELEVATED.has(r)) || ['auditor', 'policy_editor', 'helpdesk'].some((r) => roles.has(r)),
}

const PANELS = ['systemHealth', 'latestBlocks', 'appeals']

/** C-2: a role set whose activity_read admission comes from policy_editor only. */
const policyEditorAlone = (roles) =>
  roles.has('policy_editor') && !SERVER_ADMITS.activity_read(new Set([...roles].filter((r) => r !== 'policy_editor')))

/** What the console offers: the server gate, minus C-2 for latestBlocks. */
const UI_WANTS = {
  systemHealth: (roles) => SERVER_ADMITS.get_admin_identity(roles),
  latestBlocks: (roles) => SERVER_ADMITS.activity_read(roles) && !policyEditorAlone(roles),
  appeals: (roles) => SERVER_ADMITS.appeals_read(roles),
}

/** Every single role, and every pair (a session can hold several). */
const ROLE_SETS = [
  ...CONSOLE_ROLES.map((r) => [r]),
  ...CONSOLE_ROLES.flatMap((a, i) => CONSOLE_ROLES.slice(i + 1).map((b) => [a, b])),
]

describe('Overview panels match their server gate exactly (W6F-P4 P3)', () => {
  it('each panel names a gate this table mirrors', () => {
    expect(OVERVIEW_PANEL_SERVER.systemHealth.gate).toBe('get_admin_identity')
    expect(OVERVIEW_PANEL_SERVER.latestBlocks.gate).toBe('activity_read')
    expect(OVERVIEW_PANEL_SERVER.appeals.gate).toBe('appeals_read')
  })

  for (const panel of PANELS) {
    it(`${panel}: offered iff the server admits the role set (latestBlocks: minus C-2)`, () => {
      const wrong = []
      for (const roles of ROLE_SETS) {
        const want = UI_WANTS[panel](new Set(roles))
        const got = overviewPanelAccess(roleFlagsFromRoles(roles))[panel]
        if (got !== want) wrong.push(`${roles.join('+')}: UI ${got}, server ${want}`)
      }
      expect(wrong).toEqual([])
    })

    it(`${panel}: admitsSoc agrees with the server gate`, () => {
      const { gate, admitsSoc } = OVERVIEW_PANEL_SERVER[panel]
      expect(admitsSoc).toBe(SERVER_ADMITS[gate](new Set(['soc_analyst'])))
    })
  }

  it('C-2: policy_editor alone gets appeals but not latestBlocks; with helpdesk it gets both', () => {
    const pe = overviewPanelAccess(roleFlagsFromRoles(['policy_editor']))
    expect(pe.appeals).toBe(true)
    expect(pe.latestBlocks).toBe(false)
    const peHd = overviewPanelAccess(roleFlagsFromRoles(['policy_editor', 'helpdesk']))
    expect(peHd.latestBlocks).toBe(true)
  })

  it('an empty session gets none of them', () => {
    const panels = overviewPanelAccess(roleFlagsFromRoles([]))
    for (const panel of PANELS) expect(panels[panel]).toBe(false)
  })
})
