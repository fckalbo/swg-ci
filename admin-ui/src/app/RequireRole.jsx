import { Outlet } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { askRoleForNeed, roleLabel } from '@/app/capabilities.js'
import { activityReadUi, consoleGate } from '@/app/consoleRoles.js'
import { Notice } from '@/components/ksar/Notice.jsx'
import { viewsForAuth } from '@/features/role-views/access.js'

/**
 * @param {{ need: 'admin' | 'superadmin' | 'admin_or_soc' | 'soc_reader' | 'activity_read' | 'endpoint_reader' | 'policy_editor' | 'policy_view' | 'auditor' | 'audit_reader' | 'appeals_view' | 'directory_reader' | 'identity_hub' | 'console' | 'role_views' | 'noc_view', pageName?: string }} props
 * Mirrors sidecar `principal_has_required_role` for UI gating.
 * O08: typed address to a page not allowed shows who can open it (no silent redirect).
 *
 * ``soc_reader`` (UI): audit_reader ∨ soc_analyst — Activity / Logs / Cases / Data leaks.
 * Does not include policy_editor alone (C-2: policy editors stay off investigate traffic).
 * ``activity_read``: soc_reader ∨ helpdesk (scoped Activity; server requires search for helpdesk).
 * ``audit_reader`` stays elevated | auditor only (Admin changes, Unapproved apps, Reports, …).
 * ``auditor`` matches server require_role("auditor"): elevated | auditor | policy_editor
 * (Settings, About — not soc_analyst).
 * ``console`` matches server require_role("console"): any console role (Alerts; the server scopes rows).
 * ``role_views`` / ``noc_view`` (W8C-4 r4): the same rule as role-views/access.js viewsForAuth (at least one
 * role view; the NOC view = auditor or admin), so /views and /wallboard refuse instead of remapping.
 */
export function RequireRole({ need, pageName }) {
  const {
    hydrated,
    isAdmin,
    isSuperadmin,
    canPolicyEdit,
    canAuditRead,
    canSafeBrowserRead,
    canSocRead,
    canHelpdesk,
    isSocAnalyst,
    isHelpdesk,
    user,
  } = useAuth()
  const { t } = useTranslation()
  const roleViewAuth = { roles: user?.roles, isSuperadmin, isAdmin, canAuditRead, canPolicyEdit, isSocAnalyst, isHelpdesk }
  if (!hydrated) {
    return (
      <div className="bg-background text-foreground flex min-h-full items-center justify-center p-8 text-sm">
        {t('shell.loadingSession')}
      </div>
    )
  }
  const ok =
    need === 'superadmin'
      ? isSuperadmin
      : need === 'admin'
        ? isAdmin
        : need === 'admin_or_soc'
          ? Boolean(canSafeBrowserRead || isAdmin || isSocAnalyst)
          : need === 'soc_reader'
            ? Boolean(canSocRead || canAuditRead || isSocAnalyst)
            : need === 'activity_read'
              ? activityReadUi({ isAdmin, canSocRead, canAuditRead, isSocAnalyst, canHelpdesk, isHelpdesk })
              : need === 'endpoint_reader'
                ? Boolean(isAdmin || canAuditRead || isHelpdesk || canHelpdesk)
                : need === 'policy_editor'
                ? canPolicyEdit
                : need === 'policy_view'
                  ? canPolicyEdit || canAuditRead
                  : need === 'auditor'
                    ? Boolean(canAuditRead || canPolicyEdit)
                    : need === 'audit_reader'
                      ? canAuditRead
                      : need === 'appeals_view'
                        ? canAuditRead || canPolicyEdit || isHelpdesk
                        : need === 'directory_reader'
                          ? canAuditRead || canPolicyEdit
                          : need === 'identity_hub'
                            ? isAdmin || canAuditRead || canPolicyEdit
                            : need === 'console'
                              ? consoleGate({ isSuperadmin, isAdmin, canAuditRead, canPolicyEdit, isSocAnalyst, isHelpdesk, canHelpdesk })
                              : need === 'role_views'
                                ? viewsForAuth(roleViewAuth).length > 0
                                : need === 'noc_view'
                                  ? viewsForAuth(roleViewAuth).includes('noc')
                                  : false
  if (!ok) {
    const role = roleLabel({
      isSuperadmin,
      isAdmin,
      canPolicyEdit,
      canAuditRead,
      isSocAnalyst,
      isHelpdesk,
      roles: user?.roles,
    })
    const ask = askRoleForNeed(need)
    const page = pageName || 'this page'
    return (
      <div className="mx-auto flex max-w-xl flex-col gap-3 p-8" role="alert">
        <Notice tone="warning" title={t('shell.roleDeniedTitle', 'This page is not allowed for your role')}>
          {t('shell.roleDeniedDetail', {
            role,
            page,
            ask,
            defaultValue: `Your role (${role}) cannot open ${page}. Ask ${ask}.`,
          })}
        </Notice>
      </div>
    )
  }
  return <Outlet />
}
