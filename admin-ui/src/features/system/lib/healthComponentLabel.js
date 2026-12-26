/**
 * @param {string} id
 * @param {string | undefined} status
 * @param {(key: string, options?: object | string) => string} t
 */
import { legacyRbiHealthComponentId } from '@/shared/lib/rbiLegacyIds.js'
import { endpointActivityNote } from './healthPlainGroups.js'

export function healthComponentLabel(id, status, t) {
  const labelId = id === legacyRbiHealthComponentId() ? 'goblin' : id
  if (status === 'not_in_edition') {
    const base = t(`healthPage.components.${labelId}`, labelId)
    return t('healthPage.components.notInEdition', { label: base })
  }
  // Single sign-on off: no Keycloak runs, by design. "Sign-in: not configured" would read as
  // if nobody could sign in.
  if (labelId === 'keycloak' && status === 'not_configured') return t('healthPage.components.keycloakOff')
  if (labelId === 'blocky') {
    if (status === 'not_configured') return t('healthPage.components.blockyOff')
    if (status === 'healthy') return t('healthPage.components.blockyOn')
    return t(`healthPage.components.${labelId}`, labelId)
  }
  return t(`healthPage.components.${labelId}`, t('healthPage.components._other', { id }))
}

/** Local HH:MM of an ISO time (the console's own clock and language). */
export function localClock(iso) {
  const d = new Date(String(iso || ''))
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

/**
 * W6F LABA-05: the "Internet / upstream" row (sidecar/app/upstream_probe.py health_row).
 * @param {{ status?: string, detail?: string, since?: string, checked_at?: string }} row
 * @param {(key: string, options?: object | string) => string} t
 * @param {(iso: string | undefined) => string} clock
 */
function internetNote(row, t, clock) {
  if (row.status === 'healthy') return t('healthPage.internetReachable')
  if (row.status === 'unhealthy' && row.detail === 'dns_not_answering') {
    return t('healthPage.internetDnsDown', { time: clock(row.since) })
  }
  if (row.status === 'unhealthy') return t('healthPage.internetUnreachable', { time: clock(row.since) })
  if (row.detail === 'check_stale') return t('healthPage.internetCheckStale', { time: clock(row.checked_at) })
  if (row.detail === 'check_not_set_up') return t('healthPage.internetCheckNotSetUp')
  return t('healthPage.internetNotCheckedYet')
}

/**
 * Plain words under a row's state chip, or null.
 * W6-R (ruling L3141): the red "Admin trail signing" row says which case it is.
 * W6F LABA-05: the internet row says reachable, or what is wrong and since when.
 * W6F AI-WEIGHTS R3: the AI row says most checks fail, or that they were not measured.
 * @param {{ id?: string, status?: string, reason?: string, detail?: string, since?: string, checked_at?: string } | undefined} row
 * @param {(key: string, options?: object | string) => string} t
 * @param {(iso: string | undefined) => string} [clock]
 */
export function healthRowNote(row, t, clock = localClock) {
  if (!row) return null
  if (row.id === 'internet') return internetNote(row, t, clock)
  // W9-6: Grafana and Loki rows while "Use my monitoring" is on (metrics_api _off_by_choice_row and
  // _not_applied_row). The server's honesty text is not shown; these are the console's words.
  if (isOffByChoiceRow(row)) return t('ownMonitoring.health.offByChoiceNote')
  if (row.detail === 'own_monitoring_not_applied') return t('ownMonitoring.health.notApplied')
  if (row.id === 'audit_signing' && row.status === 'unhealthy') {
    if (row.reason === 'missing') return t('healthPage.auditSigningMissing')
    if (row.reason === 'too_short') return t('healthPage.auditSigningTooShort')
    return row.detail ? String(row.detail) : null
  }
  // LABA-11: company sign-in fails for every AD user while the directory does not answer.
  if (row.id === 'directory' && row.status === 'unhealthy') return t('healthPage.directoryUnreachable')
  // W6F AI-WEIGHTS R3: the AI service answered ready, but most of its checks fail (red), or the
  // monitoring that counts them did not answer (unknown). Plain words, never the raw code.
  if (row.id === 'triton' && row.detail === 'ai_checks_failing') return t('healthPage.aiChecksFailing')
  if (row.id === 'triton' && row.detail === 'ai_checks_not_measured') return t('healthPage.aiChecksNotMeasured')
  if (row.id === 'alerts_notify_path') return alertsNotifyPathNote(row, t)
  // W7 rule 7: the Endpoint activity row says its reason in plain words, never the server's English detail.
  const activity = row.id === 'endpoint_activity' ? endpointActivityNote(row, t) : null
  if (activity) return activity
  if (row.status === 'unknown' && row.detail) return t('healthPage.unknownReason', { reason: row.detail })
  return null
}

/** W9-5b: the alert notices path row's reasons (sidecar metrics_api _alerts_notify_path_rows). */
const ALERTS_NOTIFY_PATH_NOTES = {
  egress_not_used: 'healthPage.alertsNotifyPath.egressNotUsed',
  no_outbound_receiver: 'healthPage.alertsNotifyPath.noOutbound',
  'cannot_tell:receivers': 'healthPage.alertsNotifyPath.cannotTellReceivers',
  'cannot_tell:egress': 'healthPage.alertsNotifyPath.cannotTellEgress',
}

/**
 * W9-5b (rulings R4, R5): plain words for every reason, never the raw code. A red row with a reason
 * this console does not know reads "cannot tell", never nothing.
 * @param {{ status?: string, reason?: string }} row
 * @param {(key: string, options?: object | string) => string} t
 */
function alertsNotifyPathNote(row, t) {
  if (row.status === 'healthy') return t('healthPage.alertsNotifyPath.ready')
  const reason = String(row.reason || '')
  if (reason.startsWith('egress_not_ready:')) return t('healthPage.alertsNotifyPath.notReady')
  if (reason.startsWith('egress_degraded:')) return t('healthPage.alertsNotifyPath.degraded')
  const key = ALERTS_NOTIFY_PATH_NOTES[reason]
  if (key) return t(key)
  return row.status === 'unhealthy' ? t('healthPage.alertsNotifyPath.cannotTellEgress') : null
}

/**
 * W9-6: a Health row that "Use my monitoring" explains (off by your choice, or still running).
 * @param {{ status?: string, detail?: string } | undefined} row
 */
export function isOwnMonitoringRow(row) {
  return Boolean(row && (isOffByChoiceRow(row) || row.detail === 'own_monitoring_not_applied'))
}

/**
 * W9-6: a row off by "Use my monitoring" (`not_configured`, `detail: off_by_choice`). Its state chip reads
 * "Off by your choice", never "Not configured".
 * @param {{ status?: string, detail?: string } | undefined} row
 */
export function isOffByChoiceRow(row) {
  return Boolean(row && row.status === 'not_configured' && row.detail === 'off_by_choice')
}

/**
 * W6F LABA-05: the warning at the top of Health while the appliance cannot reach the internet, or null.
 * @param {{ components?: { id?: string, status?: string, detail?: string, since?: string }[] } | undefined} data
 * @param {(key: string, options?: object | string) => string} t
 * @param {(iso: string | undefined) => string} [clock]
 * @returns {{ title: string, body: string } | null}
 */
export function internetDownNotice(data, t, clock = localClock) {
  const row = (data?.components ?? []).find((c) => c && c.id === 'internet')
  if (!row || row.status !== 'unhealthy') return null
  const title =
    row.detail === 'dns_not_answering' ? t('healthPage.internetDnsDownTitle') : t('healthPage.internetDownTitle')
  return { title, body: healthRowNote(row, t, clock) }
}
