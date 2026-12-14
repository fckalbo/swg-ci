import { admin, adminOrAudit, audit, item } from './item.js'
import { dataleakItems } from './dataleaks.js'

export const investigateItems = [
  item('/activity', 'nav2.activity', 'Activity', audit),
  item('/cases', 'nav2.cases', 'Cases', adminOrAudit, { badge: 'cases', module: 'onestory' }),
  ...dataleakItems,
  item('/investigate/unapproved-apps', 'nav2.unapproved', 'Unapproved apps', audit, { module: 'casb' }),
  item('/investigate/safe-browser', 'nav2.safeBrowser', 'Safe browser sessions', admin, { module: 'rbi' }),
  item('/admin-changes', 'nav2.adminChanges', 'Admin changes', audit),
]

export const investigateSection = {
  id: 'investigate',
  labelKey: 'nav2.investigate',
  fallback: 'Investigate',
  icon: 'investigate',
  items: investigateItems,
}
