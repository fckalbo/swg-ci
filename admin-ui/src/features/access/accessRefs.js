/**
 * Single derivation of group_ref / system_ref for Access Control.
 * AD ids prefer sid, then object_guid — never cn as id.
 */

/**
 * @param {object} row
 * @param {'ad'|'local'|'keycloak'|string} [fallbackKind]
 * @returns {{ kind: string, id: string, label: string, source: string } | null}
 */
export function groupRefOf(row, fallbackKind) {
  if (!row || typeof row !== 'object') return null

  if (fallbackKind === 'ad' || row.sid || row.object_guid || row.samaccountname) {
    const id = String(row.sid || row.object_guid || '').trim()
    if (!id) return null
    return {
      kind: 'ad',
      id,
      label: String(row.cn || row.samaccountname || id),
      source: 'ad',
    }
  }

  if (fallbackKind === 'local' || row.group_id || row.namespace === 'local') {
    const id = String(row.group_id || row.id || '').trim()
    if (!id) return null
    return {
      kind: 'local',
      id,
      label: String(row.name || id),
      source: 'local',
      members_users: row.members_users || [],
      member_group_refs: row.member_group_refs || [],
      description: row.description || '',
    }
  }

  if (fallbackKind === 'keycloak' || row.path != null) {
    const id = String(row.id || '').trim()
    if (!id) return null
    return {
      kind: 'keycloak',
      id,
      label: String(row.name || row.path || id),
      source: 'keycloak',
    }
  }

  const kind = String(row.kind || row.source || fallbackKind || '').trim()
  const id = String(row.id || row.group_id || row.sid || row.object_guid || '').trim()
  if (!kind || !id) return null
  return {
    kind,
    id,
    label: String(row.label || row.name || row.cn || id),
    source: kind,
  }
}

/**
 * Flatten GET /groups (or entitlements.groups) into normalized group rows.
 * @param {object|array} input
 */
export function catalogGroups(input) {
  if (Array.isArray(input)) {
    return input.map((g) => groupRefOf(g)).filter(Boolean)
  }
  if (!input || typeof input !== 'object') return []
  const out = []
  for (const g of input.ad_groups || []) {
    const r = groupRefOf(g, 'ad')
    if (r) out.push(r)
  }
  for (const g of input.local_groups || []) {
    const r = groupRefOf(g, 'local')
    if (r) out.push(r)
  }
  for (const g of input.keycloak_groups || []) {
    const r = groupRefOf(g, 'keycloak')
    if (r) out.push(r)
  }
  return out
}

/**
 * @param {object} row
 * @param {'inside'|'outside'} half
 */
export function systemRefOf(row, half) {
  if (!row || typeof row !== 'object') return null
  const kind =
    half === 'inside' ? 'private_app' : half === 'outside' ? 'casb_app' : String(row.kind || '').trim()
  const id = String(row.id || row.app_id || row.rule_id || row.host || '').trim()
  if (!kind || !id) return null
  if (kind !== 'private_app' && kind !== 'casb_app') return null
  return {
    kind,
    id,
    label: String(row.name || row.display_name || row.host || id),
    half: kind === 'private_app' ? 'inside' : 'outside',
    from_url: row.from_url,
    to_url: row.to_url,
    host: row.host,
    enabled: row.enabled !== false,
    allowed_users_derived: row.allowed_users_derived || row.allowed_users || [],
  }
}

/** Flatten GET /systems (or entitlements.systems). */
export function catalogSystems(input) {
  if (!input || typeof input !== 'object') return { inside: [], outside: [] }
  const inside = (input.inside || []).map((s) => systemRefOf(s, 'inside')).filter(Boolean)
  const outside = (input.outside || []).map((s) => systemRefOf(s, 'outside')).filter(Boolean)
  return { inside, outside }
}

export function refKey(ref) {
  return `${ref?.kind ?? ''}:${ref?.id ?? ''}`
}

export function grantPairKey(groupRef, systemRef) {
  return `${refKey(groupRef)}|${refKey(systemRef)}`
}
