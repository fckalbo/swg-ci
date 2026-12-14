/** Map fleet site role codes to advanced.json keys. */
export function siteRoleLabelKey(role) {
  const r = String(role || '').toLowerCase()
  if (r === 'mgmt' || r === 'management') return 'sites.roles.mgmt'
  if (r === 'data') return 'sites.roles.data'
  if (r === 'both' || r === 'mgmt_data') return 'sites.roles.both'
  if (r === 'edge') return 'sites.roles.edge'
  return ''
}
