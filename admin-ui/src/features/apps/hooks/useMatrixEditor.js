import { useEffect, useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import {
  buildDraftOverlay,
  checkPolicyDryRunWithOverlay,
  deployPlan,
  useEntitlementsBundle,
  useInvalidateAccess,
  useCompileStatus,
} from '@/features/access/accessApi.js'
import { annotateDuplicateLabels, summarizeCompileResult } from '@/features/access/accessHelpers.js'
import { catalogGroups, catalogSystems, grantPairKey, refKey } from '@/features/access/accessRefs.js'
import { clearMatrixDraft, loadMatrixDraft, saveMatrixDraft } from '@/features/access/draftPersist.js'
import { indexServerGrants, nextEffect } from '@/features/access/policyDraft.js'
import { cellEnforcedForSystem } from '@/features/apps/hooks/matrixCellEnforced.js'

/** Cloud (outside) + private_app (inside) halves for Who can reach what. */
export function useMatrixEditor() {
  const invalidate = useInvalidateAccess()
  const bundleQ = useEntitlementsBundle()
  const statusQ = useCompileStatus()

  const groups = useMemo(() => catalogGroups(bundleQ.data?.groups || {}), [bundleQ.data?.groups])
  const { outside, inside } = useMemo(
    () => catalogSystems(bundleQ.data?.systems || {}),
    [bundleQ.data?.systems],
  )
  // Include private_app systems; keep cloud apps. Watch-only when Pomerium half ≠ enforced.
  const systems = useMemo(
    () => annotateDuplicateLabels([...(outside || []), ...(inside || [])]),
    [outside, inside],
  )
  const grants = bundleQ.data?.grants?.items || []
  const serverIndex = useMemo(() => indexServerGrants(grants), [grants])

  const casbHalf = statusQ.data?.half_status?.casb
  const pomHalf = statusQ.data?.half_status?.pomerium
  // Deploy/watch: private_app cells are watch-only unless Pomerium half is enforced;
  // cloud cells follow CASB half. Overall editor stays honest if either half is soft.
  const halfStatus = casbHalf
  const halfEnforced = casbHalf === 'enforced'
  const pomeriumEnforced = pomHalf === 'enforced'
  const lastCompileAt = statusQ.data?.last_compile_at ?? statusQ.data?.compiled_at ?? null

  const [draftEffects, setDraftEffects] = useState(() => new Map())
  const [hydrated, setHydrated] = useState(false)

  useEffect(() => {
    if (bundleQ.isPending || bundleQ.isError) return
    const fromServer = new Map()
    for (const g of groups) {
      for (const s of systems) {
        const k = grantPairKey(g, s)
        const existing = serverIndex.get(k)
        if (existing) {
          const eff = String(existing.effect || 'allow').toLowerCase()
          fromServer.set(k, eff === 'block' ? 'block' : 'allow')
        }
      }
    }
    const saved = loadMatrixDraft()
    const next = new Map(fromServer)
    if (saved && typeof saved === 'object') {
      for (const [pk, eff] of Object.entries(saved)) {
        const e = String(eff || '').toLowerCase()
        if (e === 'none' || e === 'absent') next.delete(pk)
        else if (e === 'allow' || e === 'block') next.set(pk, e)
      }
    }
    setDraftEffects(next)
    setHydrated(true)
  }, [bundleQ.isPending, bundleQ.dataUpdatedAt, groups, systems, serverIndex])

  const draftStats = useMemo(() => {
    let adds = 0
    let removes = 0
    let changes = 0
    for (const g of groups) {
      for (const s of systems) {
        const k = grantPairKey(g, s)
        const want = draftEffects.get(k) || 'none'
        const have = serverIndex.get(k)
        const haveEff = have ? String(have.effect || 'allow').toLowerCase() : 'none'
        if (want !== 'none' && haveEff === 'none') adds += 1
        else if (want === 'none' && haveEff !== 'none') removes += 1
        else if (want !== 'none' && haveEff !== 'none' && want !== haveEff) changes += 1
      }
    }
    return { adds, removes, changes }
  }, [groups, systems, draftEffects, serverIndex])

  const dirty = draftStats.adds > 0 || draftStats.removes > 0 || draftStats.changes > 0

  useEffect(() => {
    if (!hydrated) return
    if (!dirty) {
      clearMatrixDraft()
      return
    }
    const full = {}
    for (const g of groups) {
      for (const s of systems) {
        const k = grantPairKey(g, s)
        full[k] = draftEffects.get(k) || 'none'
      }
    }
    saveMatrixDraft(full)
  }, [hydrated, dirty, draftEffects, groups, systems])

  const desired = useMemo(() => {
    const map = new Map()
    for (const g of groups) {
      for (const s of systems) {
        const k = grantPairKey(g, s)
        map.set(k, { effect: draftEffects.get(k) || 'none' })
      }
    }
    return map
  }, [groups, systems, draftEffects])

  const resolvePair = (pairKey) => {
    const [gk, sk] = pairKey.split('|')
    const group = groups.find((g) => refKey(g) === gk)
    const system = systems.find((s) => refKey(s) === sk)
    if (!group || !system) return null
    return { group, system }
  }

  const [checkOpen, setCheckOpen] = useState(false)
  const [checkSummary, setCheckSummary] = useState(null)
  const [checkUsedOverlay, setCheckUsedOverlay] = useState(false)
  const [applyOpen, setApplyOpen] = useState(false)
  const [applyResult, setApplyResult] = useState(null)

  const checkMut = useMutation({
    mutationFn: async () => {
      if (!dirty) {
        setCheckUsedOverlay(false)
        return checkPolicyDryRunWithOverlay(null)
      }
      const overlay = buildDraftOverlay(desired, resolvePair, grants)
      setCheckUsedOverlay(
        Boolean(overlay.upserts?.length || overlay.revoke_grant_ids?.length),
      )
      return checkPolicyDryRunWithOverlay(overlay)
    },
    onSuccess: (data) => {
      const base = summarizeCompileResult(data)
      const people =
        data?.people_affected ??
        data?.affected_users ??
        data?.would_affected_users ??
        null
      setCheckSummary({ ...base, peopleAffected: people != null ? Number(people) : null })
    },
  })

  const applyMut = useMutation({
    mutationFn: async () => deployPlan({ desired, resolvePair }),
    onSuccess: async (res) => {
      setApplyResult(res)
      if (res?.status === 'ok' || res?.status === 'noop') clearMatrixDraft()
      await invalidate()
    },
  })

  function toggleCell(group, system) {
    const k = grantPairKey(group, system)
    setDraftEffects((prev) => {
      const next = new Map(prev)
      const cur = next.get(k) || 'none'
      const nxt = nextEffect(cur)
      if (nxt === 'none') next.delete(k)
      else next.set(k, nxt)
      return next
    })
  }

  function cancelDraft() {
    const next = new Map()
    for (const g of groups) {
      for (const s of systems) {
        const k = grantPairKey(g, s)
        const existing = serverIndex.get(k)
        if (existing) {
          const eff = String(existing.effect || 'allow').toLowerCase()
          next.set(k, eff === 'block' ? 'block' : 'allow')
        }
      }
    }
    clearMatrixDraft()
    setDraftEffects(next)
  }

  const activeGrantCount = grants.filter((g) => g.enabled !== false).length

  function cellEnforced(system) {
    return cellEnforcedForSystem(system, { casbEnforced: halfEnforced, pomeriumEnforced })
  }

  return {
    pending: bundleQ.isPending,
    error: bundleQ.error,
    groups,
    systems,
    draftEffects,
    halfEnforced,
    pomeriumEnforced,
    cellEnforced,
    halfStatus,
    lastCompileAt,
    dirty,
    draftStats,
    toggleCell,
    cancelDraft,
    checkMut,
    applyMut,
    checkOpen,
    setCheckOpen,
    checkSummary,
    checkUsedOverlay,
    applyOpen,
    setApplyOpen,
    applyResult,
    setApplyResult,
    counts: { groups: groups.length, systems: systems.length, grants: activeGrantCount },
  }
}
