/**
 * @param {unknown} payload
 * @returns {object[]}
 */
export function normalizeEndpointRows(payload) {
  const list = payload?.items ?? payload?.endpoints
  return Array.isArray(list) ? list : []
}

/**
 * @param {object[]} rows
 */
export function endpointIdSet(rows) {
  return new Set(
    rows.map((r) => String(r.device_id || r.id || '')).filter(Boolean),
  )
}

/**
 * First live endpoint that was not in the baseline snapshot taken before the code was issued.
 * @param {Set<string>} baselineIds committed baseline (never call before baseline is ready)
 * @param {object[]} rows
 */
export function findEndpointAfterCode(baselineIds, rows) {
  for (const row of rows) {
    const id = String(row.device_id || row.id || '')
    if (!id) continue
    if (baselineIds.has(id)) continue
    return row
  }
  return null
}
