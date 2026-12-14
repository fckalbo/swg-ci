/**
 * @param {unknown} payload API list response
 * @returns {{ available: boolean, active: number, max: number, left: number } | { available: false }}
 */
export function parseUtilization(payload) {
  const u = payload?.utilization
  if (!u || typeof u !== 'object') return { available: false }
  const max = u.max
  const active = u.active
  if (typeof max !== 'number' || !Number.isFinite(max)) return { available: false }
  const activeN = typeof active === 'number' && Number.isFinite(active) ? active : 0
  return { available: true, active: activeN, max, left: Math.max(0, max - activeN) }
}
