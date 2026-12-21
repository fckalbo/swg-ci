/**
 * Build attention rows with real counts only (no invented numbers).
 * @param {{
 *   inbox?: { available?: boolean, counts?: Record<string, number> | null } | null,
 *   certDaysLeft?: number | null,
 *   appealsPending?: number | null,
 *   licenseSeats?: { active?: number, max?: number } | null,
 *   t: (key: string, opts?: Record<string, unknown>) => string,
 * }} input
 */
export function buildAttentionItems(input) {
  const { inbox, certDaysLeft, appealsPending, licenseSeats, t } = input
  /** @type {{ id: string, severity: 'critical' | 'warning' | 'info', title: string, detail: string, action: string, to: string }[]} */
  const items = []

  if (inbox && inbox.available === false) {
    // The inbox answered available:false: say unreachable, never an empty list or 0 (W8C P4).
    items.push({
      id: 'alerts',
      severity: 'warning',
      title: `${t('console.bell.title')}: ${t('views:tileValue.unreachable')}`,
      detail: t('console.bell.readOnlyBody'),
      action: t('needsYou.alertsAction'),
      to: '/alerts',
    })
  } else if (inbox) {
    const counts = inbox.counts ?? {}
    const open = Object.values(counts).reduce((a, b) => a + Number(b || 0), 0)
    const critical = Number(counts.critical || 0)
    if (open > 0) {
      items.push({
        id: 'alerts',
        severity: critical > 0 ? 'critical' : 'warning',
        title: t('needsYou.alertsTitle', { count: open }),
        detail: critical > 0 ? t('needsYou.alertsCritical', { count: critical }) : t('needsYou.alertsDetail'),
        action: t('needsYou.alertsAction'),
        to: '/alerts',
      })
    }
  }

  if (certDaysLeft != null && Number.isFinite(certDaysLeft)) {
    const days = Math.floor(certDaysLeft)
    if (days < 0) {
      items.push({
        id: 'certificate',
        severity: 'critical',
        title: t('needsYou.certExpiredTitle', { days: Math.abs(days) }),
        detail: t('needsYou.certDetail'),
        action: t('needsYou.certAction'),
        to: '/certificates',
      })
    } else if (days <= 14) {
      items.push({
        id: 'certificate',
        severity: days <= 7 ? 'critical' : 'warning',
        title: t('needsYou.certTitle', { days }),
        detail: t('needsYou.certDetail'),
        action: t('needsYou.certAction'),
        to: '/certificates',
      })
    }
  }

  if (appealsPending != null && appealsPending > 0) {
    items.push({
      id: 'appeals',
      severity: 'info',
      title: t('needsYou.appealsTitle', { count: appealsPending }),
      detail: t('needsYou.appealsDetail'),
      action: t('needsYou.appealsAction'),
      to: '/access-requests',
    })
  }

  if (licenseSeats?.max) {
    const used = Number(licenseSeats.active ?? 0)
    const max = Number(licenseSeats.max)
    const pct = Math.round((100 * used) / max)
    if (pct >= 90) {
      items.push({
        id: 'licence',
        severity: pct >= 100 ? 'critical' : 'warning',
        title: t('needsYou.licenceTitle', { used, max }),
        detail: t('needsYou.licenceDetail'),
        action: t('needsYou.licenceAction'),
        to: '/settings/licence',
      })
    }
  }

  return sortAttention(items)
}

/** @param {ReturnType<typeof buildAttentionItems>} items */
export function sortAttention(items) {
  const rank = { critical: 0, warning: 1, info: 2 }
  return [...items].sort((a, b) => rank[a.severity] - rank[b.severity])
}
