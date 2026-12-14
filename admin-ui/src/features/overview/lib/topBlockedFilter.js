/**
 * Drop management-plane Admin UI hosts from the executive Top blocked widget.
 * @param {Array<{ domain?: string }>} items
 * @param {{ managementHost?: string, managementPort?: string|number }} [opts]
 */
export function filterManagementFromTopBlocked(items, opts = {}) {
  const rows = Array.isArray(items) ? items : []
  const host = String(opts.managementHost || '').trim().toLowerCase()
  const port = String(opts.managementPort || '8080')
  const selfHosts = new Set(
    [host, host && port ? `${host}:${port}` : '', '127.0.0.1:8080']
      .filter(Boolean)
      .map((s) => s.toLowerCase()),
  )
  return rows.filter((row) => {
    const domain = String(row?.domain || '').trim().toLowerCase()
    if (!domain) return false
    if (selfHosts.has(domain)) return false
    if (host && (domain === host || domain.startsWith(`${host}:`))) return false
    return true
  })
}
