/** Pure helpers for endpoint registry Live / Archive views (computers domain). */

const DAY_MS = 86400000

export function normalizeHostKey(hostname) {
  const s = String(hostname || '').trim().toLowerCase()
  if (!s) return ''
  return s.includes('.') ? s.split('.', 1)[0] : s
}

export function isLiveRow(row, { now = Date.now(), staleDays = 30 } = {}) {
  if (String(row?.status || '') !== 'active') return false
  const hb = row?.last_heartbeat
  if (!hb) return false
  const t = typeof hb === 'number' ? hb : Date.parse(hb)
  if (Number.isNaN(t)) return true
  return t >= now - staleDays * DAY_MS
}

export function isArchiveRow(row, opts) {
  return Boolean(row) && !isLiveRow(row, opts)
}

export function canRevokeRow(row, opts) {
  return isLiveRow(row, opts)
}

export function canDeleteRow(row, opts) {
  return isArchiveRow(row, opts)
}

export function duplicateHostnameKeys(rows) {
  const counts = new Map()
  for (const row of rows || []) {
    const key = normalizeHostKey(row?.hostname)
    if (!key) continue
    counts.set(key, (counts.get(key) || 0) + 1)
  }
  return new Set([...counts.entries()].filter(([, n]) => n > 1).map(([k]) => k))
}

export function assertArchiveOnlyIds(ids, rows, opts) {
  const byId = new Map((rows || []).map((row) => [row.device_id, row]))
  for (const id of ids || []) {
    const row = byId.get(id)
    if (!row || isLiveRow(row, opts)) {
      throw new Error('live')
    }
  }
  return ids
}
