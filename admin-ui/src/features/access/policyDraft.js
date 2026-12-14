/**
 * Pure grant draft helpers. No React / no api imports.
 * The ONLY place that writes effect ('allow'|'block') is toGrantBody.
 */

import { grantPairKey, refKey } from './accessRefs.js'

const EFFECTS = new Set(['allow', 'block'])

/**
 * @param {{ kind: string, id: string, label?: string }} group
 * @param {{ kind: string, id: string, label?: string }} system
 * @param {{ effect?: string, validUntil?: string|null, grantId?: string }} [cell]
 */
export function toGrantBody(group, system, cell = {}) {
  const effect = cell.effect && cell.effect !== 'none' ? String(cell.effect).toLowerCase() : 'allow'
  if (!EFFECTS.has(effect)) {
    throw new Error(`unsupported_effect:${effect}`)
  }
  return {
    group_ref: { kind: group.kind, id: group.id },
    system_ref: { kind: system.kind, id: system.id },
    system_name: system.label || system.id,
    effect,
    enabled: true,
    ...(cell.grantId ? { grant_id: cell.grantId } : {}),
    ...(cell.validUntil ? { valid_until: cell.validUntil } : {}),
  }
}

/** Index server grants by pair key. Skips disabled. */
export function indexServerGrants(grants) {
  const map = new Map()
  for (const g of grants || []) {
    if (!g || g.enabled === false) continue
    const gk = refKey(g.group_ref)
    const sk = refKey(g.system_ref)
    if (!gk || gk.endsWith(':') || !sk || sk.endsWith(':')) continue
    map.set(`${gk}|${sk}`, g)
  }
  return map
}

/**
 * @param {Map<string, object>} serverIndex
 * @param {Record<string, { effect: string, validUntil?: string|null }>|Map} desired
 * @param {(pairKey: string) => { group: object, system: object }|null} resolvePair
 */
export function diffDraft(serverIndex, desired, resolvePair) {
  const desiredEntries =
    desired instanceof Map ? [...desired.entries()] : Object.entries(desired || {})

  const revokes = []
  const grants = []
  const unchanged = []

  for (const [pairKey, cell] of desiredEntries) {
    const effect = String(cell?.effect || 'none').toLowerCase()
    const existing = serverIndex.get(pairKey)
    if (effect === 'none' || effect === 'absent') {
      if (existing?.grant_id) {
        revokes.push({ grant_id: existing.grant_id, pairKey })
      }
      continue
    }
    if (!EFFECTS.has(effect)) continue

    const existingEffect = String(existing?.effect || 'allow').toLowerCase()
    if (existing?.grant_id && existingEffect === effect) {
      unchanged.push({ grant_id: existing.grant_id, pairKey, effect })
      continue
    }
    const resolved = resolvePair(pairKey)
    if (!resolved) continue
    // Effect change on an existing pair: upsert in place (keep grant_id).
    grants.push(
      toGrantBody(resolved.group, resolved.system, {
        ...cell,
        effect,
        grantId: existing?.grant_id,
      }),
    )
  }

  return { revokes, grants, unchanged }
}

/**
 * Build desired cells for one group from effect map or allow set.
 * @param {object} group
 * @param {Array<object>} systems
 * @param {Map<string, string>|Set<string>} effectMap  pairKey → 'allow'|'block' (Set = allow)
 */
export function desiredForGroup(group, systems, effectMap) {
  const desired = new Map()
  const effectOf = (key) => {
    if (effectMap instanceof Map) {
      const e = effectMap.get(key)
      return e || 'none'
    }
    return effectMap.has(key) ? 'allow' : 'none'
  }

  for (const system of systems) {
    const key = grantPairKey(group, system)
    desired.set(key, { effect: effectOf(key) })
  }
  return desired
}

/** Cycle None → Allow → Block → None for the relation cell. */
export function nextEffect(current) {
  const e = String(current || 'none').toLowerCase()
  if (e === 'none' || e === 'absent') return 'allow'
  if (e === 'allow') return 'block'
  return 'none'
}

/**
 * Build dry-run overlay from a deploy plan (client draft preview).
 * @param {{ revokes: Array<{grant_id:string}>, grants: Array<object> }} plan
 */
export function overlayFromPlan(plan) {
  return {
    revoke_grant_ids: (plan?.revokes || []).map((r) => r.grant_id).filter(Boolean),
    upserts: (plan?.grants || []).map((g) => ({ ...g })),
  }
}

/**
 * Re-diff against fresh server grants; detect conflict if revoke target id flipped.
 */
export function reDiffOrConflict(previousPlan, freshGrants, desired, resolvePair) {
  const freshIndex = indexServerGrants(freshGrants)
  const next = diffDraft(freshIndex, desired, resolvePair)

  for (const r of previousPlan.revokes || []) {
    const still = [...freshIndex.values()].find((g) => g.grant_id === r.grant_id)
    const pairStill = freshIndex.get(r.pairKey)
    if (!still && pairStill && pairStill.grant_id !== r.grant_id) {
      return { conflict: true, plan: next }
    }
  }
  return { conflict: false, plan: next }
}

export { grantPairKey, refKey }
