import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { BrandMark } from '@/components/BrandLogo.jsx'
import { LocaleSwitcher } from '@/components/LocaleSwitcher.jsx'

/**
 * Full-page setup wizard chrome (no app rail), matching design/exports/S01–S11.
 * @param {{
 *   applianceLabel: string,
 *   sidebar: import('react').ReactNode,
 *   children: import('react').ReactNode,
 *   footer?: import('react').ReactNode,
 * }} props
 */
export function SetupShell({ applianceLabel, sidebar, children, footer }) {
  const { t } = useTranslation('setup')
  return (
    <div className="bg-canvas min-h-dvh text-ink">
      <header className="border-b border-seam bg-panel">
        <div className="mx-auto flex max-w-[1200px] items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <BrandMark className="size-8 shrink-0" />
            <div className="min-w-0">
              <p className="text-sm font-semibold">Amastan</p>
              <p className="text-ink-slate truncate text-xs">{t('shell.setupTitle', { name: applianceLabel })}</p>
            </div>
          </div>
          <nav aria-label={t('shell.utilityNav')} className="flex shrink-0 flex-wrap items-center gap-2 text-sm">
            <Link
              to="/"
              className="text-ink-slate hover:text-ink rounded-md px-2 py-1 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
            >
              {t('shell.finishLater')}
            </Link>
            <LocaleSwitcher />
          </nav>
        </div>
      </header>
      <div className="mx-auto grid max-w-[1200px] gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[240px_minmax(0,1fr)]">
        <aside className="lg:sticky lg:top-6 lg:self-start">{sidebar}</aside>
        <main className="mx-auto w-full max-w-[720px]">
          {children}
          {footer ? <div className="mt-8 border-t border-seam pt-6">{footer}</div> : null}
        </main>
      </div>
    </div>
  )
}
