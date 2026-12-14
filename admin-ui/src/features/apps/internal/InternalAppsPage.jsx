import { useTranslation } from 'react-i18next'
import { useZtnaStatus } from '@/features/access/accessApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { AppsDomainChrome } from '@/features/apps/components/AppsDomainChrome.jsx'
import { LicensedCloudAppsGate } from '@/features/apps/components/LicensedCloudAppsGate.jsx'
import { Link } from 'react-router-dom'
import { cn } from '@/lib/utils'

function ztnaStatusMessage(status, t) {
  const s = String(status || '').toLowerCase()
  if (s === 'configured' || s === 'enforced' || s === 'ok') return t('internal.statusLabReady')
  if (s === 'degraded') return t('internal.statusDegraded')
  return t('internal.statusNotAvailable')
}

/** A10 / A15 — ZTNA-style one app is roadmap only; never show as available. */
export default function InternalAppsPage() {
  const { t } = useTranslation('apps')
  const statusQ = useZtnaStatus()

  return (
    <LicensedCloudAppsGate title={t('internal.title')} subtitle={t('internal.subtitle')}>
      <StandardPage title={t('internal.title')} subtitle={t('internal.subtitle')} honesty={t('internal.honesty')}>
        <AppsDomainChrome active="internal" outsideStatus={undefined} lastApplied={null} />

        <Notice tone="info" title={t('internal.comingTitle')}>
          {t('internal.comingBody')}
        </Notice>

        {statusQ.isPending ? (
          <State kind="skeleton" title={t('internal.loading')} />
        ) : statusQ.isError ? (
          <State kind="error" title={t('internal.statusError')}>
            {formatApiError(statusQ.error)}
          </State>
        ) : (
          <p className="text-sm text-ink-slate">{ztnaStatusMessage(statusQ.data?.status, t)}</p>
        )}

        <div className="flex flex-wrap gap-2">
          <Chip tone="neutral">{t('chrome.coming')}</Chip>
          <Link
            to="/groups"
            className={cn(
              'inline-flex min-h-9 items-center justify-center rounded-md border border-seam-strong bg-panel px-3.5 py-2 text-sm font-medium text-ink hover:bg-panel-sunk',
            )}
          >
            {t('internal.groupsCta')}
          </Link>
        </div>

        <ul className="list-inside list-disc text-sm text-ink-slate">
          <li>{t('internal.willBe')}</li>
          <li>{t('internal.willNotBe')}</li>
        </ul>
      </StandardPage>
    </LicensedCloudAppsGate>
  )
}
