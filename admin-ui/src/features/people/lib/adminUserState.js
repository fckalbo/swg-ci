/**
 * Derive display state for a console admin row.
 * GET /admin/users returns must_change_password, second_step_enrolled, second_step_enrol_by
 * (W2-F UI fix round 1). Until an account has those keys, chips stay unknown (never invent).
 *
 * @param {Record<string, unknown>} user
 * @returns {{
 *   locked: boolean,
 *   active: boolean,
 *   mustChangePassword: boolean | null,
 *   secondStepEnrolled: boolean | null,
 *   enrollDeadline: number | null,
 * }}
 */
export function adminUserState(user) {
  const locked = Boolean(user?.disabled)
  const hasMust = Object.prototype.hasOwnProperty.call(user || {}, 'must_change_password')
  const hasEnrolled =
    Object.prototype.hasOwnProperty.call(user || {}, 'second_step_enrolled') ||
    Object.prototype.hasOwnProperty.call(user || {}, 'totp_enrolled') ||
    Object.prototype.hasOwnProperty.call(user || {}, 'totp_enrolled_at') ||
    Object.prototype.hasOwnProperty.call(user || {}, 'has_totp')
  const hasDeadline =
    Object.prototype.hasOwnProperty.call(user || {}, 'second_step_enrol_by') ||
    Object.prototype.hasOwnProperty.call(user || {}, 'totp_enroll_by')

  let secondStepEnrolled = null
  if (hasEnrolled) {
    if (typeof user.second_step_enrolled === 'boolean') secondStepEnrolled = user.second_step_enrolled
    else if (typeof user.totp_enrolled === 'boolean') secondStepEnrolled = user.totp_enrolled
    else if (user.totp_enrolled_at) secondStepEnrolled = true
    else if (typeof user.has_totp === 'boolean') secondStepEnrolled = user.has_totp
    else secondStepEnrolled = false
  }

  let enrollDeadline = null
  const rawDeadline = hasDeadline
    ? user.second_step_enrol_by ?? user.totp_enroll_by
    : null
  if (rawDeadline != null && rawDeadline !== '') {
    const n = Number(rawDeadline)
    enrollDeadline = Number.isFinite(n) ? n : null
  }

  return {
    locked,
    active: !locked,
    mustChangePassword: hasMust ? Boolean(user.must_change_password) : null,
    secondStepEnrolled,
    enrollDeadline,
  }
}
