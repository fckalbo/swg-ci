/** Pure form rules for the AI rules page; limits mirror the sidecar (policy_model.py). */
export const PHRASE_MIN = 2
export const PHRASE_MAX = 64
export const MAX_PHRASES = 20
export const DAYS_MIN = 1
export const DAYS_MAX = 90
export const PREVIEW_OVER_DAYS = 7

/**
 * One phrase per line, trimmed, blank lines dropped.
 * @param {string} text
 * @returns {{ phrases: string[], error: '' | 'none' | 'too_short' | 'too_long' | 'too_many' }}
 */
export function validatePhrases(text) {
  const phrases = String(text ?? '')
    .split('\n')
    .map((p) => p.trim())
    .filter(Boolean)
  let error = ''
  if (phrases.length === 0) error = 'none'
  else if (phrases.length > MAX_PHRASES) error = 'too_many'
  else if (phrases.some((p) => p.length < PHRASE_MIN)) error = 'too_short'
  else if (phrases.some((p) => p.length > PHRASE_MAX)) error = 'too_long'
  return { phrases, error }
}

/**
 * @param {string} type
 * @param {Record<string, string[]>} actionsFor from GET /rules
 * @returns {string[]}
 */
export function allowedActions(type, actionsFor) {
  return Array.isArray(actionsFor?.[type]) ? actionsFor[type] : []
}

/** @param {unknown} days @returns {'' | 'range'} */
export function exceptionDaysError(days) {
  const n = typeof days === 'string' && days.trim() === '' ? NaN : Number(days)
  return Number.isInteger(n) && n >= DAYS_MIN && n <= DAYS_MAX ? '' : 'range'
}

/**
 * The i18n key of a rule's counts line (ai.rules.keywords.*). Counts are the server's (GET .../preview): since the
 * later of 7 days ago and the rule's start (its preview start, or for an enforced rule when it was enforced).
 * A preview rule's counts are what it would have done; an enforced rule's are what it did. A start less than
 * 7 days ago is named instead of "in the last 7 days". An enforced rule with no enforced_at cannot tell its
 * preview hits from its own: it keeps the "would have" words.
 * @param {{ state?: string, preview_since?: number, created_at?: number, enforced_at?: number | null }} rule
 * @param {number} [nowMs]
 */
export function resultKey(rule, nowMs = Date.now()) {
  const enforced = rule?.state === 'enforce' && Number.isFinite(Number(rule?.enforced_at)) && rule?.enforced_at !== null
  const since = Number(enforced ? rule.enforced_at : (rule?.preview_since ?? rule?.created_at))
  const recent = Number.isFinite(since) && nowMs - since * 1000 < PREVIEW_OVER_DAYS * 86_400_000
  if (enforced) return recent ? 'resultEnforcedSince' : 'resultEnforced'
  return recent ? 'resultSincePreview' : 'result'
}

/** True when a rule has sat in preview longer than a week, counted from `preview_since` (the API's preview start). */
export function previewOver(rule, nowMs = Date.now()) {
  const since = Number(rule?.preview_since ?? rule?.created_at)
  return rule?.state === 'preview' && nowMs - since * 1000 > PREVIEW_OVER_DAYS * 86_400_000
}

const CODES = new Set([
  'stricter_action_needs_preview', 'new_phrases_need_preview', 'nothing_to_change',
  'too_many_rules', 'too_many_exceptions', 'groups_unavailable', 'group_truncated',
  'unknown_group', 'group_has_no_members', 'directory_unreadable',
])

/**
 * Plain-words message key for a known server error, else null (caller falls back to the raw text).
 * @returns {{ key: string, params: Record<string, unknown> } | null}
 */
export function rulesErrorKey(error) {
  const detail = error?.response?.data?.detail
  const code = detail && typeof detail === 'object' ? detail.code : undefined
  if (error?.response?.status === 409 && code === 'stale_revision') return { key: 'ai.tools.stale', params: {} }
  if (!CODES.has(code)) return null
  return { key: `ai.rules.errors.${code}`, params: detail.limit != null ? { limit: detail.limit } : {} }
}
