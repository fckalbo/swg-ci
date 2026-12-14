/**
 * @param {string | undefined | null} event
 */
export function mapCaseWebhookEvent(event) {
  if (!event) return '—'
  if (event === 'case.created' || event === 'created') return 'opened'
  if (event === 'case.escalated' || event === 'escalated') return 'escalated'
  return event
}
