/**
 * Coverage for one AI tool. The sidecar decides it (mode plus the never-inspect state) and sends it with
 * GET /api/v1/ai-guard/tools; this file only maps it to a label key and tone. It never works it out itself,
 * so the page cannot say "checked" where the server did not.
 */
export const COVERAGE_VALUES = ['universal', 'not_inspected', 'blocked', 'block_not_enforced', 'not_checked']

const TONES = {
  universal: 'allow', blocked: 'block', not_inspected: 'neutral', block_not_enforced: 'neutral', not_checked: 'neutral',
  guard_down: 'neutral', unknown: 'neutral',
}
// The coverage values that say the AI guard is acting on the tool: while the guard is not answering they read
// "Not checked right now" instead (each tool then follows its fail mode).
const GUARD_ACTING = new Set(['universal', 'blocked'])
export const COUNT_CAP = 10_000

/**
 * @param {{ coverage?: string } | null | undefined} app
 * @param {boolean} [guardDown] the AI guard is not answering (honesty rows ai_guard_health / ai_guard_cluster down)
 * @returns {string}
 */
export function coverageKey(app, guardDown = false) {
  const v = app?.coverage
  const key = COVERAGE_VALUES.includes(v) ? v : 'unknown'
  return guardDown && GUARD_ACTING.has(key) ? 'guard_down' : key
}

/**
 * The AI guard is not answering: its health row or Envoy's view of it reads down (GET /api/v1/honesty/status).
 * Unknown or unreadable rows are not "down": the banner claims only what a row says.
 * @param {{ sensors?: Array<{ id?: string, status?: string }> } | null | undefined} status
 */
export function guardDownFrom(status) {
  const rows = Array.isArray(status?.sensors) ? status.sensors : []
  return rows.some((r) => (r?.id === 'ai_guard_health' || r?.id === 'ai_guard_cluster') && r?.status === 'down')
}

/** @param {string} key */
export function coverageTone(key) {
  return TONES[key] || 'neutral'
}

/** @param {number | undefined} n @param {boolean} [capped] */
export function formatToday(n, capped = false) {
  if (capped) return `${COUNT_CAP.toLocaleString('en-US')}+`
  return Number(n || 0).toLocaleString('en-US')
}
