/** Canonical paths after the §16 Reports rollout. */
export const REPORTS_PATHS = {
  catalog: '/reports',
  auditEvidence: '/reports/audit-evidence',
  siem: '/reports/siem',
  caseWebhooks: '/reports/case-webhooks',
  unapprovedApps: '/investigate/unapproved-apps',
  safeBrowser: '/investigate/safe-browser',
}

/** @type {Record<string, string>} */
export const LEGACY_REPORTS_REDIRECTS = {
  '/audit/bundle': REPORTS_PATHS.auditEvidence,
  '/integrations/log-export': REPORTS_PATHS.siem,
  '/security/webhooks': REPORTS_PATHS.caseWebhooks,
  '/analytics/shadow-it': REPORTS_PATHS.unapprovedApps,
  '/tools/rbi': REPORTS_PATHS.safeBrowser,
}

/**
 * @param {string} pathname
 * @returns {string | null}
 */
export function legacyReportsRedirect(pathname) {
  return LEGACY_REPORTS_REDIRECTS[pathname] ?? null
}
