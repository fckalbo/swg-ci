/** Pure helpers for Access Control UI (no React). */

const PAGE_SIZE = 100

export { PAGE_SIZE }

/** Date-only values ("2026-10-30") count through end of that UTC day. */
export function isExpired(validUntil, now = Date.now()) {
  if (!validUntil) return false
  const text = String(validUntil)
  const parsed = Date.parse(text)
  if (!Number.isFinite(parsed)) return false
  const end = text.length <= 10 ? parsed + 86_400_000 : parsed
  return end < now
}

export function formatDay(validUntil) {
  if (!validUntil) return ''
  return String(validUntil).slice(0, 10)
}

/**
 * When two systems share a display name in the same half, attach a short id suffix.
 * @template {{ id?: string, label: string, half: string }} T
 * @param {T[]} list
 * @returns {(T & { dupHint?: string })[]}
 */
export function annotateDuplicateLabels(list) {
  const counts = new Map()
  const keyOf = (s) => `${s.half}|${String(s.label || '').toLowerCase()}`
  for (const s of list) counts.set(keyOf(s), (counts.get(keyOf(s)) || 0) + 1)
  return list.map((s) =>
    counts.get(keyOf(s)) > 1
      ? { ...s, dupHint: String(s.id ?? '').slice(-6) }
      : s,
  )
}

/** Object-map or array length for dry-run would_* fields. */
export function countCompileMap(value) {
  if (value == null) return 0
  if (Array.isArray(value)) return value.length
  if (typeof value === 'object') return Object.keys(value).length
  if (typeof value === 'number' && Number.isFinite(value)) return value
  return 0
}

export function summarizeCompileResult(data) {
  if (!data || typeof data !== 'object') {
    return { privateApps: 0, casbApps: 0, hash: '' }
  }
  return {
    privateApps: countCompileMap(data.would_private_apps),
    casbApps: countCompileMap(data.would_casb_apps),
    hash: String(data.compiled_hash || data.rendered_hash_after || ''),
  }
}
