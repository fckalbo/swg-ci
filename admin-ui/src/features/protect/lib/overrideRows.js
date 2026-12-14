/** @param {unknown} data */
export function overrideRowsFromApi(data) {
  if (!data || typeof data !== 'object') return []
  const map = /** @type {{ overrides?: Record<string, string> }} */ (data).overrides
  if (!map || typeof map !== 'object' || Array.isArray(map)) return []
  return Object.entries(map).map(([domain, verdict]) => ({ domain, verdict: String(verdict) }))
}
