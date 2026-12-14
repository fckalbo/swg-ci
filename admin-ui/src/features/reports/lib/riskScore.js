/**
 * Neutral risk score labels for unapproved apps — never verdict colours (design §16).
 * @param {number | null | undefined} score
 * @returns {'high' | 'medium' | 'low' | 'unknown'}
 */
export function riskScoreBand(score) {
  if (score == null || score === '') return 'unknown'
  const value = Number(score)
  if (!Number.isFinite(value)) return 'unknown'
  if (value >= 70) return 'high'
  if (value >= 40) return 'medium'
  return 'low'
}
