import { adminOrAudit, adminOrSoc, always, item } from './item.js'

/** Same rule as role-views/access.js viewsForAuth: a session with at least one role view. */
const hasRoleView = (a) => Boolean(adminOrAudit(a) || adminOrSoc(a) || a.isHelpdesk || a.canHelpdesk)
/**
 * W8 console switch: AppLayout passes ``consoleW8`` (false when off or not known, app/consoleW8.js). Off,
 * Overview is one page again (as before W8C-4). Fail closed: only ``consoleW8 === true`` shows the W8 entries;
 * an access object without the field (or with anything else) gets none.
 */
const w8 = (a) => a.consoleW8 === true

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
    item('/', 'nav2.yourDashboard', 'Your dashboard', (a) => w8(a) && always(), { end: true }),
    item('/views', 'nav2.roleViews', 'Role views', (a) => w8(a) && hasRoleView(a)),
    // Same rule as viewsForAuth for the NOC view (auditor or admin).
    item('/wallboard', 'nav2.wallboard', 'Wallboard', (a) => w8(a) && adminOrAudit(a)),
  ],
}
