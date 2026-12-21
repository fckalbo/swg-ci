/**
 * Server ``require_role("console")`` (rbac.py): any recognised console role
 * (auth.CONSOLE_ROLES = superadmin, admin, auditor, policy_editor, soc_analyst, helpdesk).
 * Takes the flags below, so every caller shares one rule instead of its own role list.
 *
 * @param {{ isSuperadmin?: boolean, isAdmin?: boolean, canAuditRead?: boolean, canPolicyEdit?: boolean,
 *   isSocAnalyst?: boolean, isHelpdesk?: boolean, canHelpdesk?: boolean } | null | undefined} flags
 */
export function consoleGate(flags) {
  return Boolean(
    flags?.isSuperadmin ||
      flags?.isAdmin ||
      flags?.canAuditRead ||
      flags?.canPolicyEdit ||
      flags?.isSocAnalyst ||
      flags?.isHelpdesk ||
      flags?.canHelpdesk,
  )
}

/**
 * Investigate traffic (Activity page, its "View all" links, the Overview Latest blocks panel).
 * Server ``require_role("activity_read")`` (rbac.py:57-58) admits elevated | auditor | policy_editor |
 * soc_analyst | helpdesk; ruling C-2 keeps policy_editor alone off investigate traffic in the console, so this
 * is activity_read minus a policy-editor-only session.
 *
 * @param {{ isAdmin?: boolean, canAuditRead?: boolean, canSocRead?: boolean, isSocAnalyst?: boolean,
 *   isHelpdesk?: boolean, canHelpdesk?: boolean } | null | undefined} flags
 */
export function activityReadUi(flags) {
  return Boolean(
    flags?.isAdmin ||
      flags?.canAuditRead ||
      flags?.canSocRead ||
      flags?.isSocAnalyst ||
      flags?.isHelpdesk ||
      flags?.canHelpdesk,
  )
}

/**
 * Console role flags derived from the session role list.
 * Single source for AuthContext helpers.
 *
 * ``canAuditRead`` is auditor-class only (admin | auditor). ``soc_analyst`` must not
 * inherit it — that flag opens audit_reader / policy / identity_hub surfaces the API
 * still refuses with 403. Soc uses ``isSocAnalyst`` / ``canSafeBrowserRead`` /
 * ``canCaseAct`` / ``canSocRead`` for the five investigate surfaces (server soc_reader
 * / admin_or_soc).
 *
 * @param {string[] | null | undefined} roles
 */
export function roleFlagsFromRoles(roles) {
  const list = Array.isArray(roles) ? roles : []
  const roleSet = new Set(list.map((r) => String(r).trim()).filter(Boolean))
  const isSuperadmin = roleSet.has('superadmin')
  const isAdmin = roleSet.has('admin') || isSuperadmin
  const isSocAnalyst = roleSet.has('soc_analyst')
  const isHelpdesk = roleSet.has('helpdesk')
  const canPolicyEdit = isAdmin || roleSet.has('policy_editor')
  const canAuditRead = isAdmin || roleSet.has('auditor')
  const canSafeBrowserRead = isAdmin || isSocAnalyst
  /** Annotate / assign / close cases (server ``admin_or_soc``); not case export. */
  const canCaseAct = isAdmin || isSocAnalyst
  /** Activity / Logs / Cases / Data leaks reads (server ``soc_reader``). */
  const canSocRead = canAuditRead || isSocAnalyst
  /** W4-H: scoped Activity / search / agent repair (server ``helpdesk`` / ``activity_read``). */
  const canHelpdesk = isAdmin || isHelpdesk
  return {
    roleSet,
    isSuperadmin,
    isAdmin,
    isSocAnalyst,
    isHelpdesk,
    canPolicyEdit,
    canAuditRead,
    canSafeBrowserRead,
    canCaseAct,
    canSocRead,
    canHelpdesk,
  }
}
