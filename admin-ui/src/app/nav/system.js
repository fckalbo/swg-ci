import { admin, audit, item } from './item.js'

/** Daily system pages. Advanced tools are nav/advanced.js, shown under this section. */
export const systemItems = [
  item('/health', 'nav2.status', 'Health', () => true),
  item('/certificates', 'nav2.certificates', 'Certificates', admin),
  item('/network', 'nav2.network', 'Network', admin),
  item('/backup', 'nav2.backup', 'Policy backup', (a) => a.isSuperadmin),
  item('/alerts', 'nav2.alerts', 'Alerts', () => true),
  item('/settings', 'nav2.settings', 'Settings', () => true),
  item('/logs', 'nav2.logs', 'Logs', audit),
  item('/about-edition', 'nav2.aboutEdition', 'About this edition', () => true),
]

export const systemSection = {
  id: 'system',
  labelKey: 'nav2.system',
  fallback: 'System',
  icon: 'system',
  items: systemItems,
}
