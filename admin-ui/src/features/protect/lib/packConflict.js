/**
 * @param {unknown} row allowlist_conflicts item from sidecar (`host`, optional `rule_id`)
 */
export function packConflictHost(row) {
  if (typeof row === 'string') return row
  if (row && typeof row === 'object') {
    const host = row.host ?? row.domain
    if (typeof host === 'string' && host) return host
  }
  return ''
}

/**
 * @param {unknown} row
 */
export function packConflictLabel(row) {
  const host = packConflictHost(row)
  if (!host) return JSON.stringify(row)
  const ruleId = row?.rule_id
  if (ruleId) return `${host} (${ruleId})`
  return host
}
