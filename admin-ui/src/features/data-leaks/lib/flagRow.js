/**
 * Map DLP ledger rows to plain-language list / drawer fields (Ksar F1–F2).
 */

/**
 * @param {string | undefined | null} ts
 * @param {(key: string, opts?: object) => string} t
 */
export function formatFlagTime(ts, t) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return String(ts)
  const now = new Date()
  const time = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate()
  if (sameDay) return t('timeToday', { time })
  const yesterday = new Date(now)
  yesterday.setDate(yesterday.getDate() - 1)
  const isYesterday =
    d.getFullYear() === yesterday.getFullYear() &&
    d.getMonth() === yesterday.getMonth() &&
    d.getDate() === yesterday.getDate()
  if (isYesterday) return t('timeYesterday', { time })
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/**
 * @param {Record<string, unknown> | null | undefined} row
 */
export function flagPrimaryLabel(row) {
  if (!row) return '—'
  return (
    row.filename_meta ||
    row.message_id ||
    row.email_subject ||
    row.dest_host ||
    '—'
  )
}

/**
 * @param {Record<string, unknown> | null | undefined} row
 * @param {(key: string, opts?: object) => string} t
 */
export function flagFindingSummary(row, t) {
  if (!row) return t('findingGap')
  const parts = []
  const samples = Array.isArray(row.masked_samples) ? row.masked_samples : []
  if (samples.length) {
    parts.push(t('findingSampleCount', { count: samples.length }))
  }
  if (row.triggered_rule) {
    parts.push(String(row.triggered_rule))
  }
  if (row.fingerprint_name) {
    const pct = row.fingerprint_similarity ?? row.similarity_percent
    if (pct != null) {
      parts.push(t('findingKnownFile', { name: row.fingerprint_name, percent: pct }))
    } else {
      parts.push(t('findingKnownFileShort', { name: row.fingerprint_name }))
    }
  }
  if (parts.length === 0) return t('findingGap')
  return parts.join(' · ')
}

/** @param {Record<string, unknown> | null | undefined} row */
export function flagPersonPc(row) {
  if (!row) return '—'
  const user = row.user_id || row.user_display || '—'
  const pc = row.device_id || row.hostname || ''
  return pc ? `${user} · ${pc}` : String(user)
}

/** @param {Record<string, unknown> | null | undefined} row */
export function flagDestination(row) {
  if (!row) return { host: '—', channel: 'web' }
  return {
    host: row.dest_host || row.destination || '—',
    channel: String(row.channel || 'web').toLowerCase(),
  }
}

/**
 * @param {Record<string, unknown> | null | undefined} row
 * @returns {'open' | 'under_review' | 'dismissed' | 'resolved' | 'none'}
 */
export function flagReviewStatus(row) {
  const c = row?.case
  const raw =
    (c && typeof c === 'object' ? /** @type {Record<string, unknown>} */ (c).case_status : null) ||
    row?.case_status ||
    'open'
  const v = String(raw).toLowerCase()
  if (v === 'under_review') return 'under_review'
  if (v === 'dismissed') return 'dismissed'
  if (v === 'resolved') return 'resolved'
  if (v === 'open') return 'open'
  return 'none'
}

/**
 * @param {'open' | 'under_review' | 'dismissed' | 'resolved' | 'none'} status
 * @param {(key: string) => string} t
 */
export function reviewStatusLabel(status, t) {
  if (status === 'under_review') return t('reviewReviewing')
  if (status === 'dismissed' || status === 'resolved') return t('reviewClosed')
  return t('reviewToReview')
}

/** @param {Record<string, unknown> | null | undefined} row */
export function flagSensitivityClass(row) {
  const c = row?.sensitivity_class || row?.class || 'Internal'
  return String(c)
}

/**
 * @param {Record<string, unknown>[]} events
 * @param {{ queueOpenCount?: number | null }} [opts]
 */
export function summarizeFlagMetrics(events, opts = {}) {
  const weekMs = 7 * 24 * 60 * 60 * 1000
  const now = Date.now()
  const openFromEvents = events.filter((row) => {
    const s = flagReviewStatus(row)
    return s === 'open' || s === 'under_review'
  }).length
  const toReview =
    typeof opts.queueOpenCount === 'number' && opts.queueOpenCount >= 0
      ? opts.queueOpenCount
      : openFromEvents
  const thisWeek = events.filter((row) => {
    const ts = row.timestamp ? new Date(String(row.timestamp)).getTime() : NaN
    return !Number.isNaN(ts) && now - ts <= weekMs
  })
  const restricted = thisWeek.filter((row) => {
    const cls = flagSensitivityClass(row).toLowerCase()
    return cls === 'restricted'
  }).length
  const people = new Set(thisWeek.map((row) => row.user_id).filter(Boolean)).size
  let oldestOpenMs = null
  for (const row of events) {
    const s = flagReviewStatus(row)
    if (s !== 'open' && s !== 'under_review') continue
    const ts = row.timestamp ? new Date(String(row.timestamp)).getTime() : NaN
    if (!Number.isNaN(ts) && (oldestOpenMs === null || ts < oldestOpenMs)) oldestOpenMs = ts
  }
  return {
    toReview,
    flaggedWeek: thisWeek.length,
    restrictedWeek: restricted,
    peopleWeek: people,
    oldestOpenDays:
      oldestOpenMs == null ? null : Math.max(0, Math.floor((now - oldestOpenMs) / (24 * 60 * 60 * 1000))),
  }
}
