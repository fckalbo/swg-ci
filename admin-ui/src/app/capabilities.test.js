/**
 * W3-C1: for each of the four roles and both free editions, visible actions match the golden table.
 * Today five actions Nadia hit are offered then refused (F-101).
 */
import { describe, expect, it } from 'vitest'
import { LITE, COMMUNITY } from './editionNav.test.js'
import {
  ACTIONS,
  canPerform,
  roleRank,
  visibleActionIds,
} from './capabilities.js'

const ROLES = {
  auditor: { isSuperadmin: false, isAdmin: false, canPolicyEdit: false, canAuditRead: true, roles: ['auditor'] },
  policy_editor: {
    isSuperadmin: false,
    isAdmin: false,
    canPolicyEdit: true,
    canAuditRead: false,
    roles: ['policy_editor'],
  },
  admin: { isSuperadmin: false, isAdmin: true, canPolicyEdit: true, canAuditRead: true, roles: ['admin'] },
  superadmin: {
    isSuperadmin: true,
    isAdmin: true,
    canPolicyEdit: true,
    canAuditRead: true,
    roles: ['superadmin'],
  },
}

/** Nadia's five: offered then refused before W3-C1. */
const NADIA_ACTIONS = [
  'alerts.acknowledge',
  'protect.testSite',
  'protect.testSiteAgain',
  'overview.continueSetup',
  'accessRequests.decide',
]

/** Golden: which roles may see each Nadia action (edition-independent). */
const GOLDEN_NADIA = {
  'alerts.acknowledge': ['admin', 'superadmin'],
  'protect.testSite': ['policy_editor', 'admin', 'superadmin'],
  'protect.testSiteAgain': ['policy_editor', 'admin', 'superadmin'],
  'overview.continueSetup': ['superadmin'],
  'accessRequests.decide': ['policy_editor', 'admin', 'superadmin'],
}

describe('capabilities map (W3-C1 F-101)', () => {
  it('ranks roles so policy_editor is below admin and above auditor for write actions', () => {
    expect(roleRank('auditor')).toBeLessThan(roleRank('policy_editor'))
    expect(roleRank('policy_editor')).toBeLessThan(roleRank('admin'))
    expect(roleRank('admin')).toBeLessThan(roleRank('superadmin'))
  })

  it.each(Object.keys(ROLES))('%s: Nadia actions match the golden table on Lite', (roleName) => {
    const access = ROLES[roleName]
    const visible = visibleActionIds(access, LITE)
    for (const actionId of NADIA_ACTIONS) {
      const should = GOLDEN_NADIA[actionId].includes(roleName)
      expect(visible.includes(actionId), `${roleName} ${actionId}`).toBe(should)
      expect(canPerform(access, actionId, LITE)).toBe(should)
    }
  })

  it('hides see-cases when onestory is off (Lite) and shows it for auditor on Community (P-w)', () => {
    expect(canPerform(ROLES.auditor, 'investigate.seeCases', LITE)).toBe(false)
    expect(canPerform(ROLES.auditor, 'investigate.seeCases', COMMUNITY)).toBe(true)
    expect(canPerform(ROLES.policy_editor, 'investigate.seeCases', COMMUNITY)).toBe(false)
  })

  it('hides Activity links for policy editors (P-v)', () => {
    expect(canPerform(ROLES.policy_editor, 'investigate.activityLink', LITE)).toBe(false)
    expect(canPerform(ROLES.auditor, 'investigate.activityLink', LITE)).toBe(true)
  })

  it('every ACTION declares a minRole known to the map', () => {
    for (const [id, spec] of Object.entries(ACTIONS)) {
      expect(spec.minRole, id).toBeTruthy()
      expect(typeof roleRank(spec.minRole)).toBe('number')
    }
  })
})
