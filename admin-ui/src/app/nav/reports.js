import { admin, adminOrAudit, item } from './item.js'

export const reportsItems = [
  item('/reports', 'nav2.reportsPage', 'Reports', adminOrAudit),
  item('/reports/audit-evidence', 'nav2.evidence', 'Audit evidence', adminOrAudit),
  item('/reports/siem', 'nav2.sendToSiem', 'Send to SIEM', admin),
  item('/reports/case-webhooks', 'nav2.webhooks', 'Case webhooks', admin, { module: 'onestory' }),
]

export const reportsSection = {
  id: 'reports',
  labelKey: 'nav2.reports',
  fallback: 'Reports',
  icon: 'reports',
  items: reportsItems,
}
