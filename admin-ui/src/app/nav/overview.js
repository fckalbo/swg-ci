import { adminOrAudit, adminOrSoc, always, item } from './item.js'

/** Same rule as role-views/access.js viewsForAuth: a session with at least one role view. */
const hasRoleView = (a) => Boolean(adminOrAudit(a) || adminOrSoc(a) || a.isHelpdesk || a.canHelpdesk)

/**
 * Overview: Your dashboard ("/", server gate console; RequireAuth admits console sessions only),
 * the role views and the NOC wallboard. The bell in the top bar opens Alerts.
 */
export const overviewSection = {
  id: 'overview',
  labelKey: 'nav2.overview',
  fallback: 'Overview',
  to: '/',
  end: true,
  icon: 'overview',
  items: [
    item('/', 'nav2.yourDashboard', 'Your dashboard', always, { end: true }),
    item('/views', 'nav2.roleViews', 'Role views', hasRoleView),
    // Same rule as viewsForAuth for the NOC view (auditor or admin).
    item('/wallboard', 'nav2.wallboard', 'Wallboard', adminOrAudit),
  ],
}
