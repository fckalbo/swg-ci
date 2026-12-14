/**
 * Flatten AD, local and optional Keycloak groups into table rows.
 * @param {{ ad_groups?: unknown[], local_groups?: unknown[], keycloak_groups?: unknown[], flags?: { ff_access_keycloak_groups?: boolean } }} data
 */
export function buildGroupRows(data) {
  const ad = data?.ad_groups || []
  const local = data?.local_groups || []
  const keycloak = data?.keycloak_groups || []
  const flags = data?.flags || {}
  const list = [
    ...ad.map((g) => ({
      key: `ad:${g.sid || g.object_guid || g.dn}`,
      source: 'ad',
      name: g.cn || g.samaccountname || g.sid,
      members: g.member_count ?? 0,
      meta: g.synced_at ? String(g.synced_at).slice(0, 19).replace('T', ' ') : '',
      truncated: Boolean(g.truncated),
      editable: false,
      author: null,
    })),
    ...local.map((g) => ({
      key: `local:${g.group_id}`,
      source: 'local',
      name: g.name,
      members: (g.members_users || []).length,
      nested: (g.member_group_refs || []).length,
      groupId: g.group_id,
      description: g.description || '',
      members_users: g.members_users || [],
      member_group_refs: g.member_group_refs || [],
      editable: true,
      author: g.created_by || g.author || null,
    })),
    ...(flags.ff_access_keycloak_groups
      ? keycloak.map((g) => ({
          key: `keycloak:${g.id}`,
          source: 'keycloak',
          name: g.name || g.path || g.id,
          members: undefined,
          meta: g.path || g.id,
          editable: false,
          author: null,
        }))
      : []),
  ]
  return list
}

/**
 * @param {ReturnType<typeof buildGroupRows>} rows
 * @param {{ search?: string, sourceFilter?: string }} filters
 */
export function filterGroupRows(rows, { search = '', sourceFilter = 'all' }) {
  const needle = search.trim().toLowerCase()
  return rows.filter((r) => {
    if (sourceFilter !== 'all' && r.source !== sourceFilter) return false
    if (needle && !String(r.name).toLowerCase().includes(needle)) return false
    return true
  })
}
