/** @param {string | null | undefined} iso */
export function formatRelativeTime(iso) {
  if (!iso) return ''
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return String(iso)
  const diffMin = Math.floor((Date.now() - t) / 60000)
  if (diffMin < 1) return 'just now'
  if (diffMin < 60) return `${diffMin}m ago`
  const diffH = Math.floor(diffMin / 60)
  if (diffH < 48) return `${diffH}h ago`
  return `${Math.floor(diffH / 24)}d ago`
}
