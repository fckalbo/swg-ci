import { describe, expect, it } from 'vitest'
import {
  desiredForGroup,
  diffDraft,
  indexServerGrants,
  nextEffect,
  overlayFromPlan,
  toGrantBody,
} from './policyDraft.js'
import { grantPairKey } from './accessRefs.js'

const group = { kind: 'ad', id: 'S-1-5-21-1', label: 'Finance' }
const sysA = { kind: 'private_app', id: 'app-a', label: 'Wiki' }
const sysB = { kind: 'private_app', id: 'app-b', label: 'Payroll' }

describe('policyDraft', () => {
  it('toGrantBody writes allow or block', () => {
    expect(toGrantBody(group, sysA)).toMatchObject({
      effect: 'allow',
      group_ref: { kind: 'ad', id: 'S-1-5-21-1' },
      system_ref: { kind: 'private_app', id: 'app-a' },
    })
    expect(toGrantBody(group, sysA, { effect: 'block' }).effect).toBe('block')
    expect(() => toGrantBody(group, sysA, { effect: 'deny' })).toThrow(/unsupported_effect/)
  })

  it('diffs revokes before grants and scopes to desired keys', () => {
    const keyA = grantPairKey(group, sysA)
    const keyB = grantPairKey(group, sysB)
    const server = indexServerGrants([
      {
        grant_id: 'g1',
        group_ref: { kind: 'ad', id: 'S-1-5-21-1' },
        system_ref: { kind: 'private_app', id: 'app-a' },
        effect: 'allow',
        enabled: true,
      },
    ])
    const desired = new Map([
      [keyA, { effect: 'none' }],
      [keyB, { effect: 'allow' }],
    ])
    const resolvePair = (pairKey) => {
      if (pairKey === keyB) return { group, system: sysB }
      if (pairKey === keyA) return { group, system: sysA }
      return null
    }
    const plan = diffDraft(server, desired, resolvePair)
    expect(plan.revokes).toEqual([{ grant_id: 'g1', pairKey: keyA }])
    expect(plan.grants).toHaveLength(1)
    expect(plan.grants[0].system_ref.id).toBe('app-b')
  })

  it('diffs allow→block as in-place upsert keeping grant_id', () => {
    const keyA = grantPairKey(group, sysA)
    const server = indexServerGrants([
      {
        grant_id: 'g1',
        group_ref: { kind: 'ad', id: 'S-1-5-21-1' },
        system_ref: { kind: 'private_app', id: 'app-a' },
        effect: 'allow',
        enabled: true,
      },
    ])
    const desired = new Map([[keyA, { effect: 'block' }]])
    const plan = diffDraft(server, desired, () => ({ group, system: sysA }))
    expect(plan.revokes).toHaveLength(0)
    expect(plan.grants).toHaveLength(1)
    expect(plan.grants[0]).toMatchObject({ grant_id: 'g1', effect: 'block' })
  })

  it('desiredForGroup builds allow/block/none from map', () => {
    const keyA = grantPairKey(group, sysA)
    const keyB = grantPairKey(group, sysB)
    const desired = desiredForGroup(
      group,
      [sysA, sysB],
      new Map([
        [keyA, 'allow'],
        [keyB, 'block'],
      ]),
    )
    expect(desired.get(keyA).effect).toBe('allow')
    expect(desired.get(keyB).effect).toBe('block')
  })

  it('cycles none → allow → block → none', () => {
    expect(nextEffect('none')).toBe('allow')
    expect(nextEffect('allow')).toBe('block')
    expect(nextEffect('block')).toBe('none')
  })

  it('overlayFromPlan maps revokes and upserts', () => {
    const ov = overlayFromPlan({
      revokes: [{ grant_id: 'g1' }],
      grants: [{ effect: 'allow', group_ref: { kind: 'ad', id: 'x' } }],
    })
    expect(ov.revoke_grant_ids).toEqual(['g1'])
    expect(ov.upserts).toHaveLength(1)
  })
})
