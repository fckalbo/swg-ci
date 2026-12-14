import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { GlobeIcon } from 'lucide-react'
import { Chip } from '@/components/ksar/Chip.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { dnsBlockingHonestState } from '@/features/protect/lib/dnsBlockingState.js'
import { getDnsBlockStatus, getDnsResolvers } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const panelLinkClass =
  'inline-flex min-h-9 items-center rounded-md border border-seam-strong bg-panel px-3 text-sm font-medium text-ink hover:bg-panel-sunk'

export default function DnsBlockingPage() {
  const { t } = useTranslation('protect')

  const statusQ = useQuery({
    queryKey: ['admin', 'dns', 'status'],
    queryFn: getDnsBlockStatus,
    refetchInterval: 60_000,
  })
  const resolversQ = useQuery({
    queryKey: ['admin', 'network', 'dns'],
    queryFn: getDnsResolvers,
  })

  const honest = dnsBlockingHonestState(statusQ.data)
  const resolvers = resolversQ.data?.resolvers
  const resolverLine =
    Array.isArray(resolvers) && resolvers.length
      ? resolvers.slice(0, 2).join(', ')
      : resolversQ.data?.primary || null

  return (
    <StandardPage
      title={t('dnsBlocking.title')}
      subtitle={t('dnsBlocking.subtitle')}
      actions={<Chip tone="neutral">{t('dnsBlocking.comingBadge')}</Chip>}
    >
      {statusQ.isPending ? <State kind="skeleton" title={t('dnsBlocking.loading')} /> : null}
      {statusQ.isError ? (
        <State
          kind="error"
          title={t('dnsBlocking.loadError')}
          actionLabel={t('rules.retry')}
          onAction={() => void statusQ.refetch()}
        >
          {`${formatApiError(statusQ.error)} ${t('dnsBlocking.loadErrorKeepsWorking')}`}
        </State>
      ) : null}

      {statusQ.isSuccess ? (
        <>
          <div
            className="mx-auto flex max-w-2xl flex-col items-center gap-4 rounded-lg border border-seam bg-panel px-6 py-10 text-center"
            data-testid="dns-blocking-roadmap"
          >
            <span className="ksar-arch border border-seam-strong bg-panel-sunk text-ink-slate" aria-hidden>
              <GlobeIcon className="size-6" />
            </span>
            <h2 className="text-lg font-semibold text-ink">{t('dnsBlocking.offTitle')}</h2>
            <p className="max-w-lg text-sm leading-relaxed text-ink-slate">{t('dnsBlocking.offBody')}</p>
            <div className="flex flex-wrap justify-center gap-2">
              <Link to="/rules?filter=block" className={panelLinkClass}>
                {t('dnsBlocking.openRules')}
              </Link>
              <Link to="/network" className={panelLinkClass}>
                {t('dnsBlocking.openResolvers')}
              </Link>
            </div>
            {resolverLine ? (
              <p className="text-xs text-ink-slate">
                {t('dnsBlocking.resolverHint', { servers: resolverLine })}
              </p>
            ) : null}
            {honest.flagReportedOn ? (
              <p className="text-xs text-ink-slate">{t('dnsBlocking.flagOnHonesty')}</p>
            ) : null}
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <section className="rounded-lg border border-seam bg-panel p-4">
              <h3 className="border-b border-seam bg-panel-sunk px-3 py-2 text-sm font-semibold text-ink">
                {t('dnsBlocking.whenOnTitle')}
              </h3>
              <ul className="space-y-3 p-4 text-sm text-ink-slate">
                <li>{t('dnsBlocking.whenOn1')}</li>
                <li>{t('dnsBlocking.whenOn2')}</li>
              </ul>
            </section>
            <section className="rounded-lg border border-seam bg-panel p-4">
              <h3 className="border-b border-seam bg-panel-sunk px-3 py-2 text-sm font-semibold text-ink">
                {t('dnsBlocking.todayTitle')}
              </h3>
              <ul className="space-y-3 p-4 text-sm text-ink-slate">
                <li>{t('dnsBlocking.today1')}</li>
                <li>{t('dnsBlocking.today2')}</li>
              </ul>
            </section>
          </div>
        </>
      ) : null}
    </StandardPage>
  )
}
