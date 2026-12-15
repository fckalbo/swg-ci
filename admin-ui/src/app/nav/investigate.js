import { activityRead, adminOrSoc, audit, item, socReader } from './item.js'
import { dataleakItems } from './dataleaks.js'

export const investigateItems = [
  item('/activity', 'nav2.activity', 'Activity', activityRead),
  item('/cases', 'nav2.cases', 'Cases', socReader, { badge: 'cases', module: 'onestory' }),
  ...dataleakItems,
  item('/investigate/unapproved-apps', 'nav2.unapproved', 'Unapproved apps', audit, { module: 'casb' }),
  item('/investigate/safe-browser', 'nav2.safeBrowser', 'Safe browser sessions', adminOrSoc, { module: 'rbi' }),
  item('/admin-changes', 'nav2.adminChanges', 'Admin changes', audit),
]

export const investigateSection = {
  id: 'investigate',
  labelKey: 'nav2.investigate',
  fallback: 'Investigate',
  icon: 'investigate',
  items: investigateItems,
}
