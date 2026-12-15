export const ROLE_OPTIONS = ['auditor', 'policy_editor', 'admin', 'superadmin']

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
  }
}
