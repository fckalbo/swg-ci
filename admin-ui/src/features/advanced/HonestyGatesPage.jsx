import { useQuery } from '@tanstack/react-query'
import { CheckIcon, XIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'
import {
  LOCK_DETAIL_KEYS,
  LOCK_LABEL_KEYS,
  SENSOR_LABEL_KEYS,
  SENSOR_STATUS_KEYS,
  formatFlagDetailLines,
  labelKeyForId,
} from './lib/honestyLabels.js'

function sensorTone(status) {
  if (status === 'ok') return 'allow'
  if (status === 'degraded') return 'neutral'
  return 'neutral'
}

function sensorLabel(t, status) {
  if (status === 'ok') return t('honesty.sensorOk')
  if (status === 'degraded') return t('honesty.sensorDegraded')
  const key = labelKeyForId(status, SENSOR_STATUS_KEYS)
  return t(key || 'honesty.sensorOff')
}

export default function HonestyGatesPage() {
  const { t } = useTranslation('advanced')
  const { isAdmin } = useAuth()
  const q = useQuery({
    queryKey: ['admin', 'honesty', 'status'],
    queryFn: async () => (await api.get('/api/v1/honesty/status')).data,
    refetchInterval: 15_000,
    enabled: isAdmin,
  })

  if (!isAdmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAdmin"
        titleKey="notAllowed.adminTitle"
        bodyKey="notAllowed.adminBody"
        pageTitleKey="honesty.title"
        pageSubtitleKey="honesty.subtitle"
        honesty="honesty.scope"
      />
    )
  }

  const locks = (q.data?.locks || []).filter((x) => x.id !== 'flags')
  const flags = (q.data?.locks || []).find((x) => x.id === 'flags')
  const sensors = q.data?.sensors || []
  const allLocksOk = locks.length > 0 && locks.every((l) => l.ok)

  return (
    <AdvancedStandardPage
      title={t('honesty.title')}
      subtitle={t('honesty.subtitle')}
      honesty={t('honesty.scope')}
      actions={
        <Button variant="secondary" disabled={q.isFetching} onClick={() => void q.refetch()}>
          {t('common.refresh')}
        </Button>
      }
    >
      {q.isPending ? (
        <State kind="skeleton" />
      ) : q.isError ? (
        <State kind="error" title={t('common.loadError')} actionLabel={t('common.refresh')} onAction={() => void q.refetch()}>
          {formatApiError(q.error)}
        </State>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="rounded-lg border border-seam bg-panel">
            <header className="flex items-center justify-between gap-2 border-b border-seam px-4 py-3">
              <h2 className="text-sm font-semibold text-ink">{t('honesty.locksTitle')}</h2>
              <Chip tone={allLocksOk ? 'allow' : 'block'}>{allLocksOk ? t('honesty.statusOk') : t('honesty.statusWarn')}</Chip>
            </header>
            <ul className="divide-y divide-seam">
              {locks.map((lock) => {
                const key = labelKeyForId(lock.id, LOCK_LABEL_KEYS)
                const title = key ? t(key) : lock.id
                const detailKey = labelKeyForId(lock.id, LOCK_DETAIL_KEYS)
                return (
                  <li key={lock.id} className="flex gap-3 px-4 py-3 text-sm">
                    <span className="mt-0.5 shrink-0" aria-hidden>
                      {lock.ok ? <CheckIcon className="size-4 text-allow" /> : <XIcon className="size-4 text-block" />}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="font-medium text-ink">{title}</div>
                      <p className="mt-0.5 text-xs text-ink-slate">{detailKey ? t(detailKey) : lock.detail}</p>
                    </div>
                    <Chip tone={lock.ok ? 'allow' : 'block'} className="shrink-0">
                      {lock.ok ? t('honesty.lockOk') : t('honesty.lockFail')}
                    </Chip>
                  </li>
                )
              })}
            </ul>
            {flags?.detail ? (
              <div className="border-t border-seam px-4 py-3 text-xs text-ink-slate">
                <p className="font-medium text-ink">{t('honesty.flagsTitle')}</p>
                <ul className="mt-1 space-y-0.5">
                  {formatFlagDetailLines(flags.detail).map((line) => (
                    <li key={line.key} className="leading-relaxed">
                      <span className="font-mono text-[0.6875rem] text-ink">{line.key}</span>
                      {line.value ? <span className="text-ink-slate"> — {line.value}</span> : null}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </section>

          <section className="rounded-lg border border-seam bg-panel">
            <header className="border-b border-seam px-4 py-3">
              <h2 className="text-sm font-semibold text-ink">{t('honesty.sensorsTitle')}</h2>
              <p className="mt-0.5 text-xs text-ink-slate">{t('honesty.sensorsHint')}</p>
            </header>
            <ul className="divide-y divide-seam">
              {sensors.map((s) => {
                const key = labelKeyForId(s.id, SENSOR_LABEL_KEYS)
                const title = key ? t(key) : t('honesty.sensorOther')
                return (
                  <li key={s.id} className="flex items-start justify-between gap-3 px-4 py-2.5 text-sm">
                    <div className="min-w-0">
                      <div className="font-medium text-ink">{title}</div>
                      <div className="mt-0.5 font-mono text-[0.6875rem] text-ink-slate">{s.id}</div>
                      {s.detail ? <p className="mt-0.5 text-xs text-ink-slate">{String(s.detail)}</p> : null}
                    </div>
                    <Chip tone={sensorTone(s.status)} className="shrink-0">
                      {sensorLabel(t, s.status)}
                    </Chip>
                  </li>
                )
              })}
            </ul>
          </section>
        </div>
      )}
    </AdvancedStandardPage>
  )
}
