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
import {
  accessStatusFromZtna,
  internalStatusMessage,
  revokeBoundMessage,
} from './internalStatus.js'

/** Internal apps — real ACCESS status when the ztna module can be on. */
export default function InternalAppsPage() {
  const { t } = useTranslation('apps')
  const statusQ = useZtnaStatus()
  const accessStatus = accessStatusFromZtna(statusQ.data)
  const moduleOff = accessStatus === 'not_available'
  const enforced = accessStatus === 'enforced'

  return (
    <LicensedCloudAppsGate title={t('internal.title')} subtitle={t('internal.subtitle')}>
      <StandardPage title={t('internal.title')} subtitle={t('internal.subtitle')} honesty={t('internal.honesty')}>
        <AppsDomainChrome
          active="internal"
          outsideStatus={undefined}
          internalStatus={accessStatus}
          lastApplied={null}
        />

        {statusQ.isPending ? (
          <State kind="skeleton" title={t('internal.loading')} />
        ) : statusQ.isError ? (
          <State kind="error" title={t('internal.statusError')}>
            {formatApiError(statusQ.error)}
          </State>
        ) : (
          <>
            <p className="text-sm text-ink-slate" data-testid="internal-access-status">
              {internalStatusMessage(statusQ.data, t)}
            </p>
            {!moduleOff ? (
              <p className="text-sm text-ink-slate" data-testid="internal-revoke-bound">
                {revokeBoundMessage(statusQ.data, t)}
              </p>
            ) : null}
            {accessStatus === 'domain_acl' ? (
              <Notice tone="warning" title={t('internal.statusDomainAcl')}>
                {t('internal.domainAclBody')}
              </Notice>
            ) : null}
          </>
        )}

        <div className="flex flex-wrap gap-2">
          <Chip tone={enforced ? 'allow' : 'neutral'} data-testid="internal-status-chip">
            {enforced
              ? t('internal.statusEnforced')
              : moduleOff
                ? t('internal.statusNotAvailable')
                : t('internal.statusNotEnforced')}
          </Chip>
          <Link
            to="/groups"
            className={cn(
              'inline-flex min-h-9 items-center justify-center rounded-md border border-seam-strong bg-panel px-3.5 py-2 text-sm font-medium text-ink hover:bg-panel-sunk',
            )}
          >
            {t('internal.groupsCta')}
          </Link>
          <Link
            to="/apps/matrix"
            className={cn(
              'inline-flex min-h-9 items-center justify-center rounded-md border border-seam-strong bg-panel px-3.5 py-2 text-sm font-medium text-ink hover:bg-panel-sunk',
            )}
          >
            {t('internal.matrixCta')}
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
