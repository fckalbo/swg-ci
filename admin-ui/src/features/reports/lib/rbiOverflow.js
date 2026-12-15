/**
 * Overflow mode when all RBI slots are in use.
 * Returns `unknown` when neither the API nor the build env reports a mode (never invent busy_page).
 * @param {Record<string, unknown> | null | undefined} status
 */
export function describeRbiOverflow(status) {
  const fromApi = status && typeof status.overflow_action === 'string' ? status.overflow_action : null
  const fromEnv =
    typeof import.meta.env.VITE_RBI_OVERFLOW_ACTION === 'string' && import.meta.env.VITE_RBI_OVERFLOW_ACTION
      ? import.meta.env.VITE_RBI_OVERFLOW_ACTION
      : typeof import.meta.env.RBI_OVERFLOW_ACTION === 'string' && import.meta.env.RBI_OVERFLOW_ACTION
        ? import.meta.env.RBI_OVERFLOW_ACTION
        : null
  const action = fromApi || fromEnv || 'unknown'
  return {
    action,
    isBusyPage: action === 'busy_page',
    isDegrade: action === 'degrade',
    isUnknown: action === 'unknown',
  }
}
