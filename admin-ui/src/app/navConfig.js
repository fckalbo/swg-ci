import { NAV_SECTIONS } from './nav/index.js'

export { NAV_SECTIONS }

/**
 * @typedef {{
 *   isSuperadmin: boolean,
 *   isAdmin: boolean,
 *   canAuditRead: boolean,
 *   canPolicyEdit: boolean,
 *   isSocAnalyst?: boolean,
 *   canSafeBrowserRead?: boolean,
 *   canSocRead?: boolean,
 *   isHelpdesk?: boolean,
 *   canHelpdesk?: boolean,
 *   isModuleOn?: (moduleId: string) => boolean,
 *   moduleState?: (moduleId: string) => 'on' | 'off' | 'absent',
 * }} NavAccess
 *
 * @typedef {{
 *   to: string,
 *   labelKey: string,
 *   fallback: string,
 *   visible: (access: NavAccess) => boolean,
 *   module: string,
 *   end: boolean,
 *   advanced: boolean,
 *   badge: string,
 *   showWhenOff: boolean,
 * }} NavItem
 */

/** Pages that stay reachable without their own rail row. */
export const EXTRA_CRUMBS = [
  { to: '/policy/readable-rules', sectionId: 'protect', labelKey: 'nav2.readableRules', fallback: 'Readable rules' },
  { to: '/computers', sectionId: 'people', labelKey: 'nav2.computers', fallback: 'Computers', prefix: true },
  { to: '/cases', sectionId: 'investigate', labelKey: 'nav2.cases', fallback: 'Cases', prefix: true },
  { to: '/email-links', sectionId: 'protect', labelKey: 'nav2.emailLinks', fallback: 'Email links' },
]

/**
 * @param {string} pathname
 * @param {string} to
 * @param {boolean} [end]
 */
export function pathMatches(pathname, to, end = false) {
  if (!to) return false
  if (to === '/' || end) return pathname === to
  return pathname === to || pathname.startsWith(`${to}/`)
}

/**
 * @param {string} pathname
 * @param {typeof NAV_SECTIONS} [sections]
 */
export function activeItem(pathname, sections = NAV_SECTIONS) {
  /** @type {{ section: (typeof NAV_SECTIONS)[number], item: NavItem | null, length: number } | null} */
  let best = null
  for (const section of sections) {
    if (section.to && pathMatches(pathname, section.to, section.end)) {
      const length = section.to.length
      if (!best || length >= best.length) best = { section, item: null, length }
    }
    for (const entry of section.items) {
      if (!pathMatches(pathname, entry.to, entry.end)) continue
      if (!best || entry.to.length > best.length) best = { section, item: entry, length: entry.to.length }
    }
  }
  return best
}

/**
 * @param {NavItem[]} items
 * @param {NavAccess} access
 * @param {{ advanced?: boolean, pathname?: string }} [opts]
 */
export function visibleItems(items, access, opts = {}) {
  return items.filter((entry) => {
    if (!entry.visible(access)) return false
    if (entry.module && access.moduleState) {
      const state = access.moduleState(entry.module)
      if (state === 'absent' || (state === 'off' && !entry.showWhenOff)) return false
    } else if (entry.module && access.isModuleOn && !access.isModuleOn(entry.module)) return false
    if (entry.advanced && !opts.advanced) {
      if (!opts.pathname || !pathMatches(opts.pathname, entry.to, entry.end)) return false
    }
    return true
  })
}

/**
 * Rail sections with their visible pages. A section with no page of its own and no visible
 * page disappears (e.g. App access on Lite).
 * @param {NavAccess} access
 * @param {{ advanced?: boolean, pathname?: string }} [opts]
 * @param {typeof NAV_SECTIONS} [sections]
 */
export function visibleSections(access, opts = {}, sections = NAV_SECTIONS) {
  return sections
    .map((section) => ({ section, items: visibleItems(section.items, access, opts) }))
    .filter(({ section, items }) => Boolean(section.to) || items.length > 0)
}

/**
 * @param {string} pathname
 */
export function breadcrumbFor(pathname) {
  const active = activeItem(pathname)
  if (active?.item) {
    return [
      {
        labelKey: active.section.labelKey,
        fallback: active.section.fallback,
        to: active.section.to || active.item.to,
      },
      { labelKey: active.item.labelKey, fallback: active.item.fallback, to: active.item.to },
    ]
  }
  if (active?.section?.to) {
    return [{ labelKey: active.section.labelKey, fallback: active.section.fallback, to: active.section.to }]
  }
  const extra = [...EXTRA_CRUMBS]
    .filter((crumb) => (crumb.prefix ? pathname === crumb.to || pathname.startsWith(`${crumb.to}/`) : pathname === crumb.to))
    .sort((a, b) => b.to.length - a.to.length)[0]
  if (!extra) return []
  const section = NAV_SECTIONS.find((entry) => entry.id === extra.sectionId)
  return [
    section ? { labelKey: section.labelKey, fallback: section.fallback, to: section.to || extra.to } : null,
    { labelKey: extra.labelKey, fallback: extra.fallback, to: pathname },
  ].filter(Boolean)
}

/**
 * @param {NavAccess} access
 */
export function roleLabelKey(access) {
  if (access.isSuperadmin) return 'shell.roleSuperadmin'
  if (access.isAdmin) return 'shell.roleAdmin'
  if (access.canPolicyEdit) return 'shell.rolePolicyEditor'
  if (access.canAuditRead) return 'shell.roleAuditor'
  if (access.isSocAnalyst) return 'shell.roleSocAnalyst'
  if (access.isHelpdesk || access.canHelpdesk) return 'shell.roleHelpdesk'
  return 'shell.roleOperator'
}
