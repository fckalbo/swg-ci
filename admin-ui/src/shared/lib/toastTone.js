/**
 * Heuristic for styling operator toasts: failures should not use success (emerald) styling.
 * @param {string | undefined | null} message
 */
export function isFailureToast(message) {
  const m = String(message || '').toLowerCase()
  return (
    m.includes('fail') ||
    m.includes('error') ||
    m.includes('denied') ||
    m.includes('unauthorized') ||
    m.includes('forbidden') ||
    m.includes('invalid')
  )
}
