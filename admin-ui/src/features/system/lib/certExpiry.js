/** Certificate expiry bands (W2-J).

Auto-renewed leaves (inspection + Admin UI when the rotator issues them): warn
only once renewal is overdue (ROTATE_BEFORE_DAYS minus the rotator check
interval); critical at 3 days or less.

Non-auto (CA, operator-imported Admin UI): warn at 30% of lifetime left,
critical at 10%.
*/

const DEFAULT_ROTATE_BEFORE_DAYS = 7
const DEFAULT_CHECK_INTERVAL_SECONDS = 1800
const CRITICAL_DAYS_AUTO = 3

/**
 * @returns {number} warn when days_left is strictly below this (auto-renewed)
 */
export function autoRenewWarnBelowDays() {
  return DEFAULT_ROTATE_BEFORE_DAYS - DEFAULT_CHECK_INTERVAL_SECONDS / 86400
}

/**
 * @param {number} lifetimeDays
 * @returns {{ warn: number, critical: number }}
 */
export function certBandThresholds(lifetimeDays) {
  const life = Number(lifetimeDays)
  if (!Number.isFinite(life) || life <= 0) {
    return { warn: 9, critical: 3 }
  }
  return { warn: life * 0.3, critical: life * 0.1 }
}

/**
 * @param {number | null | undefined} daysLeft
 * @param {{ lifetimeDays?: number, autoRenewed?: boolean } | undefined} opts
 * @returns {'ok' | 'warn' | 'rotate' | 'critical' | 'unknown'}
 */
export function certExpiryTone(daysLeft, opts) {
  if (daysLeft == null || Number.isNaN(Number(daysLeft))) return 'unknown'
  const d = Number(daysLeft)
  const lifetime = opts?.lifetimeDays
  const hasAuto = opts != null && Object.prototype.hasOwnProperty.call(opts, 'autoRenewed')

  if (hasAuto && opts.autoRenewed) {
    if (d <= CRITICAL_DAYS_AUTO) return 'critical'
    if (d < autoRenewWarnBelowDays()) return 'warn'
    return 'ok'
  }

  if (hasAuto && !opts.autoRenewed) {
    const { warn, critical } = certBandThresholds(lifetime)
    if (d <= critical) return 'critical'
    if (d <= warn) return 'warn'
    return 'ok'
  }

  // Legacy path when the caller has no auto_renewed hint: same overdue floor as
  // auto-renewed leaves (F-148). Warn only past the rotate point; never a 21-day band.
  if (d <= CRITICAL_DAYS_AUTO) return 'critical'
  if (d < autoRenewWarnBelowDays()) return 'warn'
  return 'ok'
}

/** @param {ReturnType<typeof certExpiryTone>} tone */
export function certExpiryChipTone(tone) {
  if (tone === 'critical' || tone === 'rotate') return 'block'
  if (tone === 'warn') return 'accent'
  return 'neutral'
}
