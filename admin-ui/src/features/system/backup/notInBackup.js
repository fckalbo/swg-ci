/**
 * What a configuration backup does not hold (RULING (CTO) ROW 16 NOTICE PLACE). The same stable ids, in the same
 * order, as the restore answer's `not_in_backup` list (W9, sidecar/app/backup_api.py restore_backup). A restore leaves
 * these as they are on the appliance. Labels: system.json `backup.notInBackup.items.<id>`.
 */
export const NOT_IN_BACKUP_IDS = Object.freeze([
  'identity_rules',
  'siem_destination',
  'pagerduty_key',
  'metrics_push_destinations',
  'chat_channels',
])
