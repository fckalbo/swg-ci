import { Outlet } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { askRoleForNeed, roleLabel } from '@/app/capabilities.js'
import { Notice } from '@/components/ksar/Notice.jsx'

/**
 * @param {{ need: 'admin' | 'superadmin' | 'policy_editor' | 'policy_view' | 'audit_reader' | 'appeals_view' | 'directory_reader' | 'identity_hub', pageName?: string }} props
 * Mirrors sidecar `principal_satisfies_admin_required_role` for UI gating.
 * O08: typed address to a page not allowed shows who can open it (no silent redirect).
 */
export function RequireRole({ need, pageName }) {
  const { hydrated, isAdmin, isSuperadmin, canPolicyEdit, canAuditRead, user } = useAuth()
  const { t } = useTranslation()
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
        : need === 'policy_editor'
          ? canPolicyEdit
          : need === 'policy_view'
            ? canPolicyEdit || canAuditRead
            : need === 'audit_reader' || need === 'auditor'
              ? canAuditRead
              : need === 'appeals_view'
                ? canAuditRead || canPolicyEdit
                : need === 'directory_reader'
                  ? canAuditRead || canPolicyEdit
                  : need === 'identity_hub'
                    ? isAdmin || canAuditRead || canPolicyEdit
                    : false
  if (!ok) {
    const role = roleLabel({ isSuperadmin, isAdmin, canPolicyEdit, canAuditRead, roles: user?.roles })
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
