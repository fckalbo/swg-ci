import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'

export default function ProxyCompliancePage() {
  const { t } = useTranslation('advanced')
  const { isAdmin } = useAuth()
  const statusQ = useQuery({
    queryKey: ['admin', 'proxy-compliance', 'status'],
    queryFn: async () => (await api.get('/api/v1/security/proxy-compliance/status')).data,
    enabled: isAdmin,
  })

  if (!isAdmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAdmin"
        titleKey="notAllowed.adminTitle"
        bodyKey="notAllowed.adminBody"
        pageTitleKey="proxyCompliance.title"
        pageSubtitleKey="proxyCompliance.subtitle"
        honesty="proxyCompliance.honesty"
      />
    )
  }

  const s = statusQ.data || {}
  const configured = Boolean(s.configured)
  const events = s.suspected_unproxied_events || []

  return (
    <AdvancedStandardPage title={t('proxyCompliance.title')} subtitle={t('proxyCompliance.subtitle')} honesty={t('proxyCompliance.honesty')}>
      {statusQ.isPending ? (
        <State kind="skeleton" />
      ) : statusQ.isError ? (
        <State kind="error" title={t('common.loadError')} onAction={() => void statusQ.refetch()} actionLabel={t('common.refresh')}>
          {formatApiError(statusQ.error)}
        </State>
      ) : !configured ? (
        <Notice tone="warning" title={t('proxyCompliance.notConfigured')}>
          {t('proxyCompliance.notConfiguredBody')}{' '}
          <Link to="/computers" className="font-medium text-petrol underline-offset-4 hover:underline">
            {t('proxyCompliance.offPathLink')}
          </Link>
        </Notice>
      ) : (
        <section className="rounded-lg border border-seam bg-panel">
          <header className="border-b border-seam px-4 py-3">
            <h2 className="text-sm font-semibold text-ink">{t('proxyCompliance.listTitle')}</h2>
          </header>
          {events.length === 0 ? (
            <State kind="empty" title={t('proxyCompliance.listEmpty')} />
          ) : (
            <ul className="divide-y divide-seam text-sm">
              {events.map((e) => {
                const host = e.qname || e.host || t('common.notAvailable')
                return (
                  <li key={e.event_id || `${e.client_ip}-${e.qname}-${e.ts}`} className="px-4 py-3">
                    <p className="text-ink">{t('proxyCompliance.rowHost', { host })}</p>
                    <p className="mt-1 text-xs text-ink-slate">
                      {e.device_id
                        ? t('proxyCompliance.rowClient', { client: e.device_id })
                        : t('proxyCompliance.rowUnresolved', { client: e.client_ip || '—' })}
                    </p>
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs text-ink-faint">{e.ts}</span>
                      <Link
                        to={`/computers?q=${encodeURIComponent(e.device_id || e.client_ip || '')}`}
                        className="text-xs font-medium text-petrol underline-offset-4 hover:underline"
                      >
                        {t('proxyCompliance.fixPc')}
                      </Link>
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </section>
      )}
    </AdvancedStandardPage>
  )
}
