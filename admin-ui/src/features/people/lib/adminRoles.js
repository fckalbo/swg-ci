export const ROLE_OPTIONS = [
  'auditor',
  'helpdesk',
  'soc_analyst',
  'policy_editor',
  'admin',
  'superadmin',
]

/** @param {(key: string, opts?: object) => string} t */
export function adminRoleLabels(t) {
  return {
    superadmin: t('adminUsers.roleSuperadmin', { defaultValue: 'Full control, including admin accounts.' }),
    admin: t('adminUsers.roleAdmin', { defaultValue: 'Manage policies, directory, and integrations.' }),
    policy_editor: t('adminUsers.roleEditor', { defaultValue: 'Edit policies and access rules.' }),
    auditor: t('adminUsers.roleAuditor', {
      defaultValue:
        'Reads everything, including Activity and Admin changes. Can mark logs as reviewed. Changes no rules or settings.',
    }),
    backup: t('adminUsers.roleBackup', { defaultValue: 'Super admin only' }),
    soc_analyst: t('adminUsers.roleSocAnalyst', {
      defaultValue:
        'Reads Activity, Logs, Data leaks, Cases and Safe browser history; may annotate, assign and close cases and mark logs reviewed; changes no rules, lists, settings, users or keys.',
    }),
    helpdesk: t('adminUsers.roleHelpdesk', {
      defaultValue:
        'One search for a person, PC or IP; scoped Activity (no export); why blocked; agent status and re-enrol/repair; appeals assigned to them. No policy, lists, settings, users or keys.',
    }),
  }
}
