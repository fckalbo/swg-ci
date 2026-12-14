/**
 * One-line case summary (API gap: no server field; derived from auto_open_reason + counts).
 * @param {Record<string, unknown> | null | undefined} c
 * @param {(key: string, opts?: Record<string, unknown>) => string} t
 */
export function caseSummaryLine(c, t) {
  if (!c) return ''
  if (c.summary_sentence && typeof c.summary_sentence === 'string') return c.summary_sentence

  const person = c.person_principal || c.person || t('cases.summarySomeone')
  const hosts = Array.isArray(c.hosts) ? c.hosts.length : 0
  const files = Array.isArray(c.files) ? c.files.length : 0
  const emails = Array.isArray(c.email_refs) ? c.email_refs.length : 0
  const reason = String(c.auto_open_reason || '').trim()

  if (reason) {
    return t('cases.summaryAuto', { person, reason, hosts, files, emails })
  }
  return t('cases.summaryDefault', { person, hosts, files, emails })
}
