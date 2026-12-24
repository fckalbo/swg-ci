import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { getNotifications } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import SharedRecipients from './SharedRecipients.jsx'
import ChatChannels from '@/features/system/settings/ChatChannels.jsx'
import PagerDutyCard from '@/features/system/settings/PagerDutyCard.jsx'
import SnmpTraps from '@/features/system/settings/SnmpTraps.jsx'

/** Y14 — Alertmanager, admin banner, shared mail, chat, PagerDuty (through Alertmanager), SNMP; not a SIEM. */
export default function WhereTheyGoPanel() {
  const { t } = useTranslation()
  const q = useQuery({ queryKey: ['admin', 'notifications', 'catalog'], queryFn: getNotifications })

  return (
    <div className="flex flex-col gap-5">
      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="font-heading text-base font-semibold text-ink">{t('alerts.where.alwaysOnTitle')}</h2>
        <ul className="mt-2 list-disc ps-5 text-sm text-ink-slate">
          <li>{t('alerts.where.adminBanner')}</li>
          <li>{t('alerts.where.alertmanager')}</li>
        </ul>
        {q.isPending ? <State kind="skeleton" /> : null}
        {q.isError ? (
          <State kind="error" title={t('alerts.where.catalogError')}>
            {formatApiError(q.error)}
          </State>
        ) : null}
        {q.data ? (
          <p className="mt-2 text-sm text-ink-slate">
            {t('alerts.where.catalogMeta', {
              firing: q.data?.alertmanager_firing ?? 0,
              days: q.data?.leaf_days_left ?? '—',
            })}
          </p>
        ) : null}
      </section>

      <SharedRecipients />

      <section className="rounded-lg border border-seam bg-panel p-4">
        <ChatChannels />
      </section>
      {/* W9-5 §6.3: PagerDuty is sent by the alert service, not a chat channel: its own card. */}
      <section className="rounded-lg border border-seam bg-panel p-4">
        <PagerDutyCard />
      </section>
      <section className="rounded-lg border border-seam bg-panel p-4">
        <SnmpTraps />
      </section>

      <Notice tone="info" title={t('alerts.where.siemTitle')}>
        {t('alerts.where.siemBody')}
      </Notice>
    </div>
  )
}
