/**
 * @param {object} row
 */
export function trafficRowHasIdentifyingFields(row) {
  if (!row || typeof row !== 'object') return false
  return Boolean(
    String(row.device_id ?? '').trim() ||
      String(row.source_hostname || row.hostname || '').trim() ||
      String(row.client_ip || row.source_ip || '').trim(),
  )
}

/**
 * True when the API returned rows but none can be tied to an endpoint.
 * @param {object[]} rows
 */
export function trafficRowsLackIdentifyingFields(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return false
  return rows.every((row) => !trafficRowHasIdentifyingFields(row))
}

/**
 * @param {object[]} rows
 * @param {{ device_id?: string, id?: string, hostname?: string, last_ip?: string, client_ip?: string }} endpoint
 */
export function trafficRowsForEndpoint(rows, endpoint) {
  if (!endpoint || !Array.isArray(rows)) return []
  const deviceId = String(endpoint.device_id || endpoint.id || '').trim()
  const host = String(endpoint.hostname || '').trim().toLowerCase()
  const ip = String(endpoint.last_ip || endpoint.client_ip || endpoint.ip || '').trim()
  return rows.filter((row) => {
    const rowDevice = String(row.device_id ?? '').trim()
    if (deviceId && rowDevice && deviceId === rowDevice) return true
    const srcHost = String(row.source_hostname || row.hostname || '').trim().toLowerCase()
    const srcIp = String(row.client_ip || row.source_ip || '').trim()
    if (host && srcHost && (srcHost === host || srcHost.startsWith(`${host}.`))) return true
    if (ip && srcIp && ip === srcIp) return true
    return false
  })
}
