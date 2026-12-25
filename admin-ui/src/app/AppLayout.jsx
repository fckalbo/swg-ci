import { useEffect, useState } from 'react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { ChevronDownIcon, ChevronRightIcon, MenuIcon } from 'lucide-react'
import { useTheme } from 'next-themes'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { LocaleSwitcher, I18nSync } from '@/components/LocaleSwitcher.jsx'
import { ThemeSync } from '@/app/ThemeSync.jsx'
import { normalizeTheme } from '@/shared/lib/theme.js'
import { useAuth } from '@/app/AuthContext.jsx'
import { asideNavClass } from '@/app/asideNavClass.js'
import { api } from '@/shared/lib/api.js'
import { useEdition } from '@/app/EditionContext.jsx'
import { BrandMark } from '@/components/BrandLogo.jsx'
import SidebarNav from '@/app/SidebarNav.jsx'
import ShellSearch from '@/app/ShellSearch.jsx'
import GatewaySyncStatus from '@/app/GatewaySyncStatus.jsx'
import TasksButton from '@/features/tasks/TasksButton.jsx'
import ConsoleBell from '@/features/alerts/bell/ConsoleBell.jsx'
import NotificationBell from '@/features/system/alerts/NotificationBell.jsx'
import { useConsoleW8 } from '@/app/consoleW8.js'
import { ChangePasswordDialog } from '@/features/auth/ChangePasswordDialog.jsx'
import { RegenerateRecoveryDialog } from '@/features/auth/RegenerateRecoveryDialog.jsx'
import { MustAcknowledgeRecoveryGate } from '@/features/auth/MustAcknowledgeRecoveryGate.jsx'
import { breadcrumbFor, roleLabelKey } from '@/app/navConfig.js'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'

/**
 * Authenticated shell, matched to design/exports/01-rules-overview.png:
 * one slate plane, a 248px rail and a 60px top bar.
 */
export default function AppLayout() {
  const { t } = useTranslation(['translation', 'people'])
  const { pathname } = useLocation()
  const {
    user,
    signOut,
    isSuperadmin,
    canPolicyEdit,
    isAdmin,
    canAuditRead,
    isSocAnalyst,
    canSafeBrowserRead,
    canSocRead,
    isHelpdesk,
    canHelpdesk,
    secondStepEnrolled,
    mustAcknowledgeRecovery,
  } = useAuth()
  const { isModuleOn, moduleState } = useEdition()
  const { theme, setTheme } = useTheme()
  const [themeMounted, setThemeMounted] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    setThemeMounted(true)
  }, [])

  const [menuOpen, setMenuOpen] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [pwdOpen, setPwdOpen] = useState(false)
  const [recoveryOpen, setRecoveryOpen] = useState(false)
  const qc = useQueryClient()
  const isLocalInteractive = user?.method !== 'sso'
  // F-154: replace recovery only when enrolled (fail closed when auth-check omits the field).
  const showReplaceRecovery = isLocalInteractive && secondStepEnrolled === true

  const { on: consoleW8 } = useConsoleW8()
  const access = {
    isSuperadmin,
    isAdmin,
    canAuditRead,
    canPolicyEdit,
    isSocAnalyst,
    canSafeBrowserRead,
    canSocRead,
    isHelpdesk,
    canHelpdesk,
    isModuleOn,
    moduleState,
    // W8 console switch: false when off or not known (fail closed); the rail hides the W8 entries.
    consoleW8,
  }
  const shell = shellSurfaceAccess(access)

  const themeMut = useMutation({
    mutationFn: async (nextTheme) => {
      const { data } = await api.put('/api/user/preferences', { theme: nextTheme })
      return data?.preferences ?? null
    },
    onSuccess: (prefs) => {
      if (prefs && typeof prefs === 'object') qc.setQueryData(['user', 'preferences'], prefs)
    },
  })

  function cycleTheme() {
    const current = normalizeTheme(theme)
    const next = current === 'dark' ? 'light' : 'dark'
    setTheme(next)
    // Persist only when server admits preferences (user_prefs.py:92 console).
    if (shell.preferences) {
      themeMut.mutate(next, { onError: () => {} })
    }
  }

  const themeButtonLabel = !themeMounted
    ? t('common.theme')
    : normalizeTheme(theme) === 'dark'
      ? t('common.themeLight')
      : t('common.themeDark')

  const initials = (user?.username ?? 'U').slice(0, 2).toUpperCase()
  const crumbs = breadcrumbFor(pathname)
  const role = t(roleLabelKey(access))

  if (mustAcknowledgeRecovery) {
    return <MustAcknowledgeRecoveryGate />
  }

  return (
    <>
      <ThemeSync />
      <I18nSync />
      <div className="flex h-screen min-h-0 flex-row overflow-hidden bg-ground text-ink">
        {mobileNavOpen ? (
          <button
            type="button"
            className="fixed inset-0 z-40 bg-[var(--scrim)] md:hidden"
            aria-label={t('shell.closeNavigation')}
            onClick={() => setMobileNavOpen(false)}
          />
        ) : null}

        <aside className={asideNavClass(mobileNavOpen)}>
          <div className="flex items-center gap-2.5 px-4 py-4">
            <BrandMark size={28} />
            <span className="truncate text-[15px] font-semibold">{t('app.name')}</span>
          </div>
          <SidebarNav access={access} onNavigate={() => setMobileNavOpen(false)} />
          <GatewaySyncStatus variant="rail" />
        </aside>

        <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          <header className="grid h-[60px] shrink-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 border-b border-rail-seam bg-ground px-4 md:grid-cols-[minmax(0,1fr)_minmax(16rem,28rem)_minmax(0,1fr)] md:px-6 lg:grid-cols-[minmax(6rem,1fr)_minmax(14rem,28rem)_auto]">
            <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="rounded-md p-1 text-ink md:hidden focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
              onClick={() => setMobileNavOpen(true)}
              aria-label={t('shell.openNavigation')}
            >
              <MenuIcon className="size-5" />
            </button>
            <nav aria-label={t('shell.breadcrumb')} className="hidden min-w-0 sm:block">
              <ol className="flex min-w-0 items-center gap-1 text-sm">
                {crumbs.map((crumb, index) => {
                  const last = index === crumbs.length - 1
                  return (
                    <li key={`${crumb.to}-${crumb.labelKey}`} className="flex min-w-0 items-center gap-1">
                      {index > 0 ? <ChevronRightIcon className="size-3.5 shrink-0 text-ink-faint rtl:rotate-180" aria-hidden /> : null}
                      {last ? (
                        <span className="truncate font-medium text-ink">{t(crumb.labelKey, crumb.fallback)}</span>
                      ) : (
                        <Link to={crumb.to} className="truncate text-ink-slate hover:text-ink">
                          {t(crumb.labelKey, crumb.fallback)}
                        </Link>
                      )}
                    </li>
                  )
                })}
              </ol>
            </nav>
            </div>
            <ShellSearch />
            <div className="flex items-center justify-end gap-3">
            <GatewaySyncStatus />
            {canAuditRead || canPolicyEdit ? <TasksButton /> : null}
            {/* Bell: shellSurfaceAccess.notificationBell is the shared console gate (PR 322). The W8 ConsoleBell
                only with the W8 console on; otherwise the earlier bell (same scoped inbox list). */}
            {shell.notificationBell ? consoleW8 ? <ConsoleBell /> : <NotificationBell /> : null}
            <div className="relative">
              <button
                type="button"
                className="flex items-center gap-2 rounded-md py-1 ps-1 pe-2 text-start hover:bg-panel-sunk focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
                aria-expanded={menuOpen}
                aria-haspopup="menu"
                aria-label={t('shell.userMenu')}
                onClick={() => setMenuOpen((open) => !open)}
              >
                <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-petrol-wash text-xs font-semibold text-petrol">
                  {initials}
                </span>
                <span className="hidden min-w-0 max-w-[10rem] leading-tight md:block">
                  <span className="block truncate text-sm font-medium">{user?.username ?? t('common.account')}</span>
                  <span className="block truncate text-xs text-ink-slate">{role}</span>
                </span>
                <ChevronDownIcon className="hidden size-4 text-ink-slate md:block" aria-hidden />
              </button>
              {menuOpen ? (
                <>
                  <button type="button" className="fixed inset-0 z-40 cursor-default" aria-label={t('ksar.close')} onClick={() => setMenuOpen(false)} />
                  <div role="menu" className="absolute end-0 z-50 mt-1 w-56 rounded-lg border border-seam bg-panel py-1 text-sm text-ink shadow-[var(--shadow-dialog)]">
                    <div className="px-3 py-2" onClick={(event) => event.stopPropagation()}>
                      <LocaleSwitcher />
                    </div>
                    {shell.settings ? (
                      <button
                        type="button"
                        role="menuitem"
                        className="block w-full px-3 py-2 text-start hover:bg-petrol-wash"
                        onClick={() => {
                          setMenuOpen(false)
                          navigate('/settings')
                        }}
                      >
                        {t('nav.settings')}
                      </button>
                    ) : null}
                    <button type="button" role="menuitem" className="block w-full px-3 py-2 text-start hover:bg-petrol-wash" onClick={cycleTheme}>
                      {themeButtonLabel}
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      className="block w-full px-3 py-2 text-start hover:bg-petrol-wash"
                      onClick={() => {
                        setMenuOpen(false)
                        setPwdOpen(true)
                      }}
                    >
                      {t('common.changePassword')}
                    </button>
                    {showReplaceRecovery ? (
                      <button
                        type="button"
                        role="menuitem"
                        className="block w-full px-3 py-2 text-start hover:bg-petrol-wash"
                        onClick={() => {
                          setMenuOpen(false)
                          setRecoveryOpen(true)
                        }}
                      >
                        {t('people:signIn.regenerateRecovery')}
                      </button>
                    ) : null}
                    <button
                      type="button"
                      role="menuitem"
                      className="block w-full px-3 py-2 text-start text-block hover:bg-block-wash"
                      onClick={() => {
                        setMenuOpen(false)
                        signOut()
                        navigate('/login')
                      }}
                    >
                      {t('common.signOut')}
                    </button>
                  </div>
                </>
              ) : null}
            </div>
            </div>
          </header>

          <main className="min-h-0 flex-1 overflow-y-auto bg-ground">
            <div className="page-shell">
              <Outlet />
            </div>
          </main>
        </div>
      </div>

      <ChangePasswordDialog
        open={pwdOpen}
        onClose={() => setPwdOpen(false)}
        username={user?.username || ''}
        isSso={user?.method === 'sso'}
      />
      <RegenerateRecoveryDialog
        open={recoveryOpen}
        onClose={() => setRecoveryOpen(false)}
        isSso={user?.method === 'sso'}
      />
    </>
  )
}
