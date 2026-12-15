import { useEffect, useState } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  AppWindowIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  FileTextIcon,
  FolderSearchIcon,
  LayoutDashboardIcon,
  SettingsIcon,
  ShieldIcon,
  UsersIcon,
} from 'lucide-react'
import { useEdition } from '@/app/EditionContext.jsx'
import OperatorToolLinks from '@/app/OperatorToolLinks.jsx'
import { activeItem, visibleSections } from '@/app/navConfig.js'
import { api } from '@/shared/lib/api.js'
import { cn } from '@/lib/utils'

const ADVANCED_KEY = 'amastan.nav.advanced'
const OPEN_KEY = 'amastan.nav.open'

const ICONS = {
  overview: LayoutDashboardIcon,
  protect: ShieldIcon,
  people: UsersIcon,
  apps: AppWindowIcon,
  investigate: FolderSearchIcon,
  reports: FileTextIcon,
  system: SettingsIcon,
}

function readJson(key, fallback) {
  try {
    const raw = window.localStorage.getItem(key)
    return raw == null ? fallback : JSON.parse(raw)
  } catch {
    return fallback
  }
}

/** Cases counter from the real list. Hidden when the API does not say how many. */
function CaseCount() {
  const q = useQuery({
    queryKey: ['admin', 'cases', 'nav-count'],
    queryFn: async () => (await api.get('/api/v1/cases', { params: { limit: 50 } })).data,
    staleTime: 30_000,
    retry: false,
  })
  const items = Array.isArray(q.data?.items) ? q.data.items : null
  const total = typeof q.data?.total === 'number' ? q.data.total : items && items.length < 50 ? items.length : null
  if (!total) return null
  return (
    <span className="ms-auto rounded-full bg-petrol-fill px-1.5 text-[11px] font-semibold text-[var(--on-fill)] tabular-nums">
      {total > 99 ? '99+' : total}
    </span>
  )
}

function writeJson(key, value) {
  try {
    window.localStorage.setItem(key, JSON.stringify(value))
  } catch {
    /* private window: the menu still works, it just does not remember */
  }
}

/**
 * @param {boolean} active
 * @param {string} [className]
 */
export function subitemClass(active, className) {
  return cn(
    'flex items-center gap-2 rounded-e-md px-3.5 py-1.5 text-sm text-ink',
    active
      ? 'bg-petrol-wash font-semibold text-petrol shadow-[inset_3px_0_0_var(--petrol)] rtl:shadow-[inset_-3px_0_0_var(--petrol)]'
      : 'hover:bg-panel-sunk',
    className,
  )
}

/**
 * @param {import('./navConfig.js').NavItem[]} entries
 * @param {import('i18next').TFunction} t
 */
function renderItems(entries, t) {
  return entries.map((entry) => {
    const label = t(entry.labelKey, entry.fallback)
    const className = ({ isActive }) =>
      cn(subitemClass(isActive), 'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol')
    const badge =
      entry.badge === 'cases' ? (
        <CaseCount />
      ) : entry.badge === 'coming' ? (
        <span className="shrink-0 rounded border border-dashed border-seam px-1.5 py-0.5 text-[10px] font-medium text-ink-faint">
          {t('shell.comingSoon', 'Coming soon')}
        </span>
      ) : null
    return (
      <NavLink key={entry.to} to={entry.to} end={entry.end} className={className}>
        <span className="min-w-0 flex-1">{label}</span>
        {badge}
      </NavLink>
    )
  })
}

/**
 * Pages of modules the edition does not have are hidden (see nav item `module`). The rail waits
 * for the first GET /admin/edition answer (or a short timeout) so hidden pages never flash.
 * @param {{ access: import('./navConfig.js').NavAccess, onNavigate?: () => void }} props
 */
export default function SidebarNav({ access, onNavigate }) {
  const { t } = useTranslation()
  const { ready } = useEdition()
  const { pathname } = useLocation()
  const active = activeItem(pathname)
  const activeSectionId = active?.section?.id ?? 'overview'

  const [showAdvanced, setShowAdvanced] = useState(() => Boolean(readJson(ADVANCED_KEY, false)))
  const [openId, setOpenId] = useState(() => {
    const saved = readJson(OPEN_KEY, null)
    return typeof saved === 'string' ? saved : activeSectionId
  })

  useEffect(() => writeJson(ADVANCED_KEY, showAdvanced), [showAdvanced])
  useEffect(() => writeJson(OPEN_KEY, openId), [openId])
  useEffect(() => {
    if (activeSectionId) setOpenId(activeSectionId)
  }, [activeSectionId])

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <nav
        className="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto px-2 py-2"
        aria-label={t('app.console')}
        aria-busy={!ready}
        onClick={onNavigate}
      >
        {!ready ? <p className="sr-only">{t('shell.loadingSession')}</p> : null}
        {ready && visibleSections(access, { advanced: showAdvanced, pathname }).map(({ section, items }) => {
          const Icon = ICONS[section.icon] || LayoutDashboardIcon
          const open = openId === section.id && items.length > 0
          const sectionActive = activeSectionId === section.id && !active?.item
          return (
            <div key={section.id}>
              {section.to && items.length === 0 ? (
                <NavLink
                  to={section.to}
                  end={section.end}
                  className={({ isActive }) =>
                    cn(
                      'flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol',
                      isActive ? 'bg-petrol-wash font-semibold text-petrol' : 'text-ink hover:bg-panel-sunk',
                    )
                  }
                  onClick={() => setOpenId(section.id)}
                >
                  <Icon className="size-[17px] shrink-0 text-ink-slate" aria-hidden />
                  {t(section.labelKey, section.fallback)}
                </NavLink>
              ) : (
                <button
                  type="button"
                  className={cn(
                    'flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-start text-sm text-ink hover:bg-panel-sunk focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol',
                    sectionActive && 'bg-petrol-wash font-semibold text-petrol',
                  )}
                  aria-expanded={open}
                  onClick={(event) => {
                    event.stopPropagation()
                    setOpenId((current) => (current === section.id ? '' : section.id))
                  }}
                >
                  <Icon className="size-[17px] shrink-0 text-ink-slate" aria-hidden />
                  <span className="min-w-0 flex-1">{t(section.labelKey, section.fallback)}</span>
                  {open ? (
                    <ChevronDownIcon className="size-4 shrink-0 text-ink-slate" aria-hidden />
                  ) : (
                    <ChevronRightIcon className="size-4 shrink-0 text-ink-faint rtl:rotate-180" aria-hidden />
                  )}
                </button>
              )}
              {open ? (
                <div className="ms-[22px] flex flex-col border-s border-seam">
                  {renderItems(items.filter((entry) => !entry.advanced), t)}
                  {items.some((entry) => entry.advanced) ? (
                    <p className="px-3.5 pt-3 pb-1 text-xs font-semibold text-ink-slate">{t('nav2.advanced', 'Advanced')}</p>
                  ) : null}
                  {renderItems(items.filter((entry) => entry.advanced), t)}
                  {section.id === 'system' && items.some((entry) => entry.advanced) && (access.isAdmin || access.canAuditRead) ? (
                    <OperatorToolLinks className={subitemClass(false)} />
                  ) : null}
                </div>
              ) : null}
            </div>
          )
        })}
      </nav>
      <label className="flex cursor-pointer items-center gap-2 border-t border-rail-seam px-4 py-3 text-xs text-ink-slate">
        <input
          type="checkbox"
          className="size-3.5 accent-[var(--petrol-fill)]"
          checked={showAdvanced}
          onChange={(event) => setShowAdvanced(event.target.checked)}
        />
        {t('shell.showAdvanced', 'Show advanced tools')}
      </label>
    </div>
  )
}
