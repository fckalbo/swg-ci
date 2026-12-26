/** Plain-language labels for admin trail action codes (F-055). Raw code stays on hover. */

const LABELS = {
  whitelist_add: 'Added to allow list',
  whitelist_remove: 'Removed from allow list',
  blocklist_add: 'Added to block list',
  blocklist_remove: 'Removed from block list',
  override_set: 'Set an override',
  override_remove: 'Removed an override',
  endpoint_delete: 'Removed a computer',
  endpoint_revoke: 'Revoked a computer',
  endpoint_enroll: 'Enrolled a computer',
  endpoint_enroll_refused: 'Refused a computer enrolment',
  endpoint_enroll_refused_suppressed: 'Refused more enrolments this hour (not listed one by one)',
  enrollment_code_create: 'Created an enrolment code',
  enrollment_code_revoke: 'Revoked an enrolment code',
  admin_user_create: 'Created a console account',
  admin_user_delete: 'Removed a console account',
  admin_user_update: 'Changed a console account',
  admin_user_totp_enrolled: 'Turned on two-step sign-in',
  admin_user_totp_recovery_regenerated: 'Replaced recovery codes',
  notification_acknowledged: 'Acknowledged an alert',
  'notification.acknowledged': 'Acknowledged an alert',
  'notification.closed': 'Closed an alert',
  dlp_rule_create: 'Created a data-leak rule',
  dlp_rule_update: 'Changed a data-leak rule',
  dlp_rule_delete: 'Removed a data-leak rule',
  dlp_fingerprint_add: 'Added a fingerprint',
  dlp_fingerprint_delete: 'Removed a fingerprint',
  dlp_policy_update: 'Changed data-leak policy',
  network_apply: 'Applied network settings',
  network_confirm: 'Confirmed network settings',
  network_rollback: 'Rolled back network settings',
  backup_create: 'Created a backup',
  backup_restore: 'Restored a backup',
  audit_incomplete_acknowledged: 'Acknowledged unfinished trail rows',
  category_domains_add: 'Added sites to a category',
  category_clear: 'Cleared a category',
  shadow_it_accept_risk: 'Accepted the risk of a cloud app',
  shadow_it_action: 'Recorded a choice for a cloud app',
  case_status_change: 'Changed the status of a case',
}

/** Common filter choices including removals and account changes (F-055). */
export const TRAIL_ACTION_OPTIONS = [
  '__all__',
  'whitelist_add',
  'whitelist_remove',
  'blocklist_add',
  'blocklist_remove',
  'override_set',
  'override_remove',
  'endpoint_delete',
  'endpoint_revoke',
  'admin_user_create',
  'admin_user_delete',
  'admin_user_update',
  'dlp_rule_create',
  'dlp_rule_update',
  'dlp_rule_delete',
  'notification.acknowledged',
  'notification.closed',
  'network_apply',
  'backup_create',
  'backup_restore',
]

export function plainActionLabel(action, t) {
  const code = String(action || '')
  if (!code) return '—'
  const key = `adminChanges.action.${code}`
  const translated = t(key, { defaultValue: '' })
  if (translated && translated !== key) return translated
  return LABELS[code] || code.replace(/[._]/g, ' ')
}
