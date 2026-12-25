import { admin, consoleRole, item, policy, socReader } from './item.js'

/** Daily system pages. Advanced tools are nav/advanced.js, shown under this section. */
export const systemItems = [
  // system-health: get_admin_identity (metrics_api.py:2347) — any console session incl. soc.
  item('/health', 'nav2.status', 'Service status', () => true),
  // Visible when the caller may hit Tasks API (require_role("auditor") ⇒ admin|auditor|policy_editor).
  item('/tasks', 'nav2.tasks', 'Tasks', policy),
  item('/certificates', 'nav2.certificates', 'Certificates', admin),
  item('/network', 'nav2.network', 'Network', admin),
  item('/backup', 'nav2.backup', 'Policy backup', (a) => a.isSuperadmin),
  // update status/upload/verify/start/rollback: require_role("superadmin") (update_api.py).
  item('/updates', 'nav2.updates', 'Updates', (a) => a.isSuperadmin),
  // inbox: require_role("console"), rows scoped per role on the server (notifications/routes.py:43, W8C-1).
  item('/alerts', 'nav2.alerts', 'Alerts', consoleRole),
  // preferences (Appearance): require_role("console") (user_prefs.py:92); admin rows stay admin on the page.
  item('/settings', 'nav2.settings', 'Settings', consoleRole),
  item('/logs', 'nav2.logs', 'Logs', socReader),
  // about box: require_role("auditor") — not soc (licensing/routes.py:356).
  item('/about-edition', 'nav2.aboutEdition', 'About this edition', policy),
]

export const systemSection = {
  id: 'system',
  labelKey: 'nav2.system',
  fallback: 'System',
  icon: 'system',
  items: systemItems,
}
