/**
 * Access Control API wrappers + sole grant mutation path (deployPlan).
 * Pages must not call /grants directly.
 */

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'
import {
  diffDraft,
  indexServerGrants,
  overlayFromPlan,
  reDiffOrConflict,
} from './policyDraft.js'

const ACCESS = '/api/v1/access'
const ZTNA = '/api/v1/ztna'

const unwrap = (r) => (r && typeof r === 'object' && 'data' in r ? r.data : r)
const get = async (url) => unwrap(await api.get(url))
const post = async (url, body) => unwrap(await api.post(url, body))
const del = async (url) => unwrap(await api.delete(url))

export const accessKeys = {
  all: ['admin', 'access'],
  groups: ['admin', 'access', 'groups'],
  systems: ['admin', 'access', 'systems'],
  entitlements: ['admin', 'access', 'entitlements'],
  grants: ['admin', 'access', 'grants'],
  status: ['admin', 'access', 'compile-status'],
}

export const ztnaKeys = {
  all: ['admin', 'ztna'],
  status: ['admin', 'ztna', 'status'],
  apps: ['admin', 'ztna', 'apps'],
}

export const useAccessGroups = () =>
  useQuery({ queryKey: accessKeys.groups, queryFn: () => get(`${ACCESS}/groups`) })

export const useAccessSystems = () =>
  useQuery({ queryKey: accessKeys.systems, queryFn: () => get(`${ACCESS}/systems`) })

export const useEntitlementsBundle = () =>
  useQuery({ queryKey: accessKeys.entitlements, queryFn: () => get(`${ACCESS}/entitlements`) })

export const useCompileStatus = () =>
  useQuery({
    queryKey: accessKeys.status,
    queryFn: () => get(`${ACCESS}/compile-status`),
    staleTime: 15_000,
  })

export const useZtnaStatus = () =>
  useQuery({ queryKey: ztnaKeys.status, queryFn: () => get(`${ZTNA}/status`) })

export const useZtnaApps = () =>
  useQuery({ queryKey: ztnaKeys.apps, queryFn: () => get(`${ZTNA}/apps`) })

export function useInvalidateAccess() {
  const qc = useQueryClient()
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: accessKeys.all }),
      qc.invalidateQueries({ queryKey: ztnaKeys.all }),
    ])
}

export const fetchGrants = () => get(`${ACCESS}/grants`)

/** Saved-state dry-run (no overlay). */
export const checkPolicyDryRun = () => post(`${ACCESS}/compile?dry_run=true`)

/**
 * Dry-run with optional unsaved-draft overlay.
 * @param {{ upserts?: object[], revoke_grant_ids?: string[] }|null} overlay
 */
export const checkPolicyDryRunWithOverlay = (overlay) =>
  post(`${ACCESS}/compile?dry_run=true`, overlay ? { overlay } : {})

export const compileNow = () => post(`${ACCESS}/compile`)
export const createLocalGroup = (body) => post(`${ACCESS}/groups`, body)
export const deleteLocalGroup = (groupId) => del(`${ACCESS}/groups/${encodeURIComponent(groupId)}`)
export const createZtnaApp = (body) => post(`${ZTNA}/apps`, body)
export const deleteZtnaApp = (appId) => del(`${ZTNA}/apps/${encodeURIComponent(appId)}`)
export const seedDemoApp = () => post(`${ZTNA}/apps/seed-demo`)

/** Outside CASB-lite system create (domain rule). */
export const createCasbAppRule = async (body) =>
  unwrap(await api.put('/api/v1/policy/casb/app-rule', body))

export const deleteCasbAppRule = (ruleId) =>
  del(`/api/v1/policy/casb/app-rule/${encodeURIComponent(ruleId)}`)

/**
 * Sole grant mutation path. Uses /grants/batch (one compile). Never trailing /compile.
 * @param {{
 *   desired: Map|Record,
 *   resolvePair: (pairKey: string) => { group: object, system: object }|null,
 *   onStep?: (step: object) => void,
 * }} opts
 */
export async function deployPlan({ desired, resolvePair, onStep }) {
  const fresh = await fetchGrants()
  const items = fresh?.items || []
  const index = indexServerGrants(items)
  let plan = diffDraft(index, desired, resolvePair)

  if (plan.revokes.length === 0 && plan.grants.length === 0) {
    return {
      status: 'noop',
      applied: [],
      failed: null,
      compile: null,
      plan,
    }
  }

  const again = await fetchGrants()
  const check = reDiffOrConflict(plan, again?.items || [], desired, resolvePair)
  if (check.conflict) {
    return {
      status: 'partial',
      applied: [],
      failed: { op: 'conflict', error: 'grants_changed_underneath' },
      compile: null,
      plan: check.plan,
    }
  }
  plan = check.plan

  try {
    const res = await post(`${ACCESS}/grants/batch`, {
      revokes: plan.revokes.map((r) => r.grant_id),
      grants: plan.grants,
    })
    const applied = res?.applied || []
    for (const step of applied) {
      onStep?.({ ...step, ok: true })
    }
    if (res?.failed) {
      onStep?.({ ...res.failed, ok: false })
      return {
        status: 'partial',
        applied,
        failed: res.failed,
        compile: res?.compile ?? null,
        plan,
      }
    }
    return {
      status: res?.status === 'noop' ? 'noop' : 'ok',
      applied,
      failed: null,
      compile: res?.compile ?? null,
      plan,
    }
  } catch (error) {
    onStep?.({ op: 'batch', ok: false, error })
    return {
      status: 'partial',
      applied: [],
      failed: { op: 'batch', error },
      compile: null,
      plan,
    }
  }
}

/**
 * Build overlay for Check policy from current desired draft.
 */
export function buildDraftOverlay(desired, resolvePair, serverItems) {
  const index = indexServerGrants(serverItems || [])
  const plan = diffDraft(index, desired, resolvePair)
  return overlayFromPlan(plan)
}
