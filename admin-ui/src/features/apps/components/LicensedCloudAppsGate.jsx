import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'
import { cn } from '@/lib/utils'
import { NotLicensed } from '@/components/ksar/NotLicensed.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'

/**
 * fn_10 / shadow_it_analytics licence gate (A11).
 * @param {{ title: string, subtitle?: string, children: import('react').ReactNode }} props
 */
export function LicensedCloudAppsGate({ title, subtitle, children }) {
  const { t } = useTranslation('apps')
  const { isLoading, isShadowItEnabled } = useEntitlements()

  if (isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <PageHead title={title} subtitle={subtitle} />
        <State kind="skeleton" />
      </div>
    )
  }

  if (!isShadowItEnabled) {
    return (
      <div className="flex flex-col gap-5">
        <PageHead title={title} subtitle={subtitle} />
        <NotLicensed>
          {t('notLicensed.body')}
          <Link
            to="/settings/licence"
            className={cn(
              'mt-4 inline-flex min-h-9 items-center justify-center rounded-md border border-seam-strong bg-panel px-3.5 py-2 text-sm font-medium text-ink hover:bg-panel-sunk',
            )}
          >
            {t('notLicensed.openLicence')}
          </Link>
        </NotLicensed>
      </div>
    )
  }

  return children
}
