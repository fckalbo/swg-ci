/**
 * Overflow mode when all RBI slots are in use. API does not expose this yet — read from build env when set.
 * @param {Record<string, unknown> | null | undefined} status
 */
export function describeRbiOverflow(status) {
  const fromApi = status && typeof status.overflow_action === 'string' ? status.overflow_action : null
  const fromEnv =
    typeof import.meta.env.VITE_RBI_OVERFLOW_ACTION === 'string'
      ? import.meta.env.VITE_RBI_OVERFLOW_ACTION
      : typeof import.meta.env.RBI_OVERFLOW_ACTION === 'string'
        ? import.meta.env.RBI_OVERFLOW_ACTION
        : null
  const action = fromApi || fromEnv || 'busy_page'
  return {
    action,
    isBusyPage: action === 'busy_page',
    isDegrade: action === 'degrade',
  }
}
