/**
 * Turn list rows into plain sentences for the readable-rules preview (no mock data).
 * @param {{ allow?: string[], block?: string[], forced?: { host: string, verdict: string }[] }} lists
 * @param {(key: string, opts?: object) => string} t
 */
export function buildReadablePreviewLines(lists, t) {
  /** @type {string[]} */
  const out = []
  for (const host of lists.block ?? []) {
    if (out.length >= 12) break
    out.push(t('readableRules.lineBlock', { host }))
  }
  for (const host of lists.allow ?? []) {
    if (out.length >= 12) break
    out.push(t('readableRules.lineAllow', { host }))
  }
  for (const row of lists.forced ?? []) {
    if (out.length >= 12) break
    if (row.verdict === 'rbi' || row.verdict === 'open_safely') {
      out.push(t('readableRules.lineOpenSafely', { host: row.host }))
    } else if (row.verdict === 'allow') {
      out.push(t('readableRules.lineForceAllow', { host: row.host }))
    } else if (row.verdict === 'block') {
      out.push(t('readableRules.lineForceBlock', { host: row.host }))
    }
  }
  return out
}
