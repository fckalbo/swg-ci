/**
 * W9 item 9 (finding W10 F1): read GET /admin/selftest/last the way the sidecar answers it
 * (sidecar/app/selftest/routes.py:22, the gate of the /last handler):
 *   {available: false, report: null, reason}  or  {available: true, report}
 * The report is `amastan selftest --json` (appliance-cli/internal/selftest/selftest.go Report):
 *   {version, started_at, duration_ms, layout, summary, checks: [{id, title, status, detail, fix}]}
 * with status pass | warn | fail | skip (sidecar/app/selftest/probe.py:27).
 *
 * Fail closed: "passed" only when a report exists, it has at least one check and every check is
 * "pass". Anything that does not match the shape is "unreadable", never "passed".
 */

const STATUSES = new Set(['pass', 'warn', 'fail', 'skip'])

/** Reason codes from sidecar/app/selftest/store.py classify_last_report. Anything else is not shown. */
const KNOWN_REASONS = new Set(['no_report', 'state_dir_missing'])

/** @param {unknown} v */
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/**
 * A real run time, or null. Go's zero time.Time marshals as year 1: that is not a run time.
 * @param {unknown} v
 */
function runTime(v) {
  if (typeof v !== 'string' || !v) return null
  const ms = Date.parse(v)
  if (!Number.isFinite(ms)) return null
  if (new Date(ms).getUTCFullYear() < 2000) return null
  return new Date(ms)
}

/** @param {unknown} v */
function text(v) {
  return typeof v === 'string' ? v.trim() : ''
}

/**
 * @typedef {{ id: string, title: string, fix: string }} SelfTestItem
 * @typedef {(
 *   | { kind: 'none', reason: 'no_report' | 'state_dir_missing' | null }
 *   | { kind: 'unreadable' }
 *   | { kind: 'empty', when: Date | null }
 *   | { kind: 'passed', when: Date | null, count: number }
 *   | { kind: 'issues', when: Date | null, failed: SelfTestItem[], warned: SelfTestItem[], skipped: SelfTestItem[] }
 * )} SelfTestView
 */

/**
 * @param {unknown} data body of GET /admin/selftest/last
 * @returns {SelfTestView}
 */
export function selfTestView(data) {
  if (!isPlainObject(data) || typeof data.available !== 'boolean') return { kind: 'unreadable' }
  if (data.available === false) {
    const reason = typeof data.reason === 'string' && KNOWN_REASONS.has(data.reason) ? data.reason : null
    return { kind: 'none', reason: /** @type {'no_report' | 'state_dir_missing' | null} */ (reason) }
  }
  const report = data.report
  if (!isPlainObject(report) || !Array.isArray(report.checks)) return { kind: 'unreadable' }
  /** @type {Record<string, SelfTestItem[]>} */
  const by = { pass: [], warn: [], fail: [], skip: [] }
  for (const c of report.checks) {
    if (!isPlainObject(c) || typeof c.status !== 'string' || !STATUSES.has(c.status)) return { kind: 'unreadable' }
    const id = text(c.id)
    by[c.status].push({ id, title: text(c.title) || id, fix: text(c.fix) })
  }
  const when = runTime(report.started_at)
  if (report.checks.length === 0) return { kind: 'empty', when }
  if (by.pass.length === report.checks.length) return { kind: 'passed', when, count: by.pass.length }
  return { kind: 'issues', when, failed: by.fail, warned: by.warn, skipped: by.skip }
}
