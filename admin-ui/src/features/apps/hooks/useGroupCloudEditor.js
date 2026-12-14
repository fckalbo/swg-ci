import { useEffect, useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import {
  buildDraftOverlay,
  checkPolicyDryRunWithOverlay,
  deployPlan,
  useAccessSystems,
  useCompileStatus,
  useEntitlementsBundle,
  useInvalidateAccess,
} from '@/features/access/accessApi.js'
import { outsideAdapter } from '@/features/access/halfAdapters.js'
import { catalogGroups, grantPairKey, refKey } from '@/features/access/accessRefs.js'
import { summarizeCompileResult } from '@/features/access/accessHelpers.js'
import {
  clearDraftEffects,
  loadDraftEffects,
  saveDraftEffects,
} from '@/features/access/draftPersist.js'
import { desiredForGroup, indexServerGrants, nextEffect } from '@/features/access/policyDraft.js'

const HALF = 'outside'

/**
 * Group × cloud-app grant editor (A01–A03).
 * @returns {object}
 */
export function useGroupCloudEditor() {
  const invalidate = useInvalidateAccess()
  const bundleQ = useEntitlementsBundle()
  const systemsQ = useAccessSystems()
  const statusQ = useCompileStatus()

  const groups = useMemo(
    () => catalogGroups(bundleQ.data?.groups || {}),
    [bundleQ.data?.groups],
  )
  const adapter = useMemo(
    () => outsideAdapter(systemsQ.data || bundleQ.data?.systems || {}),
    [systemsQ.data, bundleQ.data?.systems],
  )
  const systems = adapter.systems || []
  const grants = bundleQ.data?.grants?.items || []
  const serverIndex = useMemo(() => indexServerGrants(grants), [grants])

  const halfStatus = statusQ.data?.half_status?.casb
  const halfEnforced = halfStatus === 'enforced'
  const lastCompileAt = statusQ.data?.last_compile_at ?? statusQ.data?.compiled_at ?? null

  const [selectedKey, setSelectedKey] = useState('')
  const selected = groups.find((g) => refKey(g) === selectedKey) || groups[0] || null

  const [draftEffects, setDraftEffects] = useState(() => new Map())
  const [draftGroupKey, setDraftGroupKey] = useState('')

  useEffect(() => {
    if (!selected) return
    const key = refKey(selected)
    if (key === draftGroupKey) return
    const fromServer = new Map()
    for (const s of systems) {
      const k = grantPairKey(selected, s)
      const existing = serverIndex.get(k)
      if (existing) {
        const eff = String(existing.effect || 'allow').toLowerCase()
        fromServer.set(k, eff === 'block' ? 'block' : 'allow')
      }
    }
    const saved = loadDraftEffects(HALF, key)
    const next = new Map(fromServer)
    if (saved && typeof saved === 'object') {
      for (const [pk, eff] of Object.entries(saved)) {
        const e = String(eff || '').toLowerCase()
        if (e === 'none' || e === 'absent') next.delete(pk)
        else if (e === 'allow' || e === 'block') next.set(pk, e)
      }
    }
    setDraftGroupKey(key)
    setDraftEffects(next)
  }, [selected, systems, serverIndex, draftGroupKey])

  const desired = useMemo(() => {
    if (!selected) return new Map()
    return desiredForGroup(selected, systems, draftEffects)
  }, [selected, systems, draftEffects])

  const draftStats = useMemo(() => {
    if (!selected) return { adds: 0, removes: 0, changes: 0 }
    let adds = 0
    let removes = 0
    let changes = 0
    for (const s of systems) {
      const k = grantPairKey(selected, s)
      const want = draftEffects.get(k) || 'none'
      const have = serverIndex.get(k)
      const haveEff = have ? String(have.effect || 'allow').toLowerCase() : 'none'
      if (want !== 'none' && haveEff === 'none') adds += 1
      else if (want === 'none' && haveEff !== 'none') removes += 1
      else if (want !== 'none' && haveEff !== 'none' && want !== haveEff) changes += 1
    }
    return { adds, removes, changes }
  }, [selected, systems, draftEffects, serverIndex])

  const dirty = draftStats.adds > 0 || draftStats.removes > 0 || draftStats.changes > 0

  useEffect(() => {
    if (!selected || !draftGroupKey) return
    if (refKey(selected) !== draftGroupKey) return
    if (!dirty) {
      clearDraftEffects(HALF, draftGroupKey)
      return
    }
    const full = new Map()
    for (const s of systems) {
      const k = grantPairKey(selected, s)
      full.set(k, draftEffects.get(k) || 'none')
    }
    saveDraftEffects(HALF, draftGroupKey, full)
  }, [selected, draftGroupKey, draftEffects, dirty, systems])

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
      if (res?.status === 'ok' || res?.status === 'noop') {
        if (selected) clearDraftEffects(HALF, refKey(selected))
      }
      await invalidate()
      setDraftGroupKey('')
    },
  })

  function toggleSystem(system) {
    if (!selected) return
    const k = grantPairKey(selected, system)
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
    if (!selected) return
    const next = new Map()
    for (const s of systems) {
      const k = grantPairKey(selected, s)
      const existing = serverIndex.get(k)
      if (existing) {
        const eff = String(existing.effect || 'allow').toLowerCase()
        next.set(k, eff === 'block' ? 'block' : 'allow')
      }
    }
    clearDraftEffects(HALF, refKey(selected))
    setDraftEffects(next)
  }

  const pending = bundleQ.isPending || systemsQ.isPending
  const error = bundleQ.error || systemsQ.error

  return {
    pending,
    error,
    groups,
    systems,
    selected,
    setSelectedKey,
    draftEffects,
    halfEnforced,
    halfStatus,
    lastCompileAt,
    dirty,
    draftStats,
    toggleSystem,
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
  }
}
