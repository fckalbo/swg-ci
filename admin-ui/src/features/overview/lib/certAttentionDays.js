/**
 * Most urgent certificate horizon from leaf and CA status (floor days_left).
 * @param {{ leaf?: { days_left?: number }, ca?: { days_left?: number } } | null | undefined} status
 * @returns {number | null}
 */
export function certAttentionDays(status) {
  if (!status) return null
  /** @type {number[]} */
  const values = []
  for (const key of ['leaf', 'ca']) {
    const raw = status[key]?.days_left
    if (raw != null && Number.isFinite(Number(raw))) values.push(Math.floor(Number(raw)))
  }
  if (!values.length) return null
  return Math.min(...values)
}
