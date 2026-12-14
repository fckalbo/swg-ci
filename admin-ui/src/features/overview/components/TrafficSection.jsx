import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { Segmented } from '@/components/ksar/Segmented.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { localeMeta } from '@/i18n/locales.js'

/**
 * @param {{ pct: number, active: boolean }} props
 */
export function HourBar({ pct, active }) {
  return (
    <span
      data-testid="hour-bar"
      className={`w-full min-h-[4px] rounded-t ${active ? 'bg-petrol' : 'bg-panel-sunk'}`}
      style={{ height: `${Math.max(4, pct)}%` }}
      aria-hidden
    />
  )
}

/**
 * @param {{
 *   hours: number,
 *   onHours: (h: number) => void,
 *   loading?: boolean,
 *   error?: boolean,
 *   onRetry?: () => void,
 *   verdicts?: { allow?: number, block?: number, rbi?: number },
 *   hourly?: { hour?: string, count?: number }[],
 *   firstDay?: boolean,
 * }} props
 */
export function TrafficSection({ hours, onHours, loading, error, onRetry, verdicts, hourly, firstDay }) {
  const { t, i18n } = useTranslation('overview')
  const auth = useAuth()
  const { canAuditRead } = auth
  const showActivityLink = canPerform(auth, 'investigate.activityLink')
  const dir = localeMeta(i18n.language).dir

  const total = (verdicts?.allow ?? 0) + (verdicts?.block ?? 0) + (verdicts?.rbi ?? 0)
  const stats = [
    { key: 'allow', count: verdicts?.allow ?? 0, tone: 'text-allow' },
    { key: 'block', count: verdicts?.block ?? 0, tone: 'text-block' },
    { key: 'safe', count: verdicts?.rbi ?? 0, tone: 'text-safe' },
  ]

  const chartRows = useMemo(() => {
    const rows = hourly ?? []
    const max = Math.max(1, ...rows.map((r) => Number(r.count) || 0))
    return rows.map((row) => ({
      label: formatHour(row.hour, i18n.language),
      count: Number(row.count) || 0,
      pct: Math.round((100 * (Number(row.count) || 0)) / max),
    }))
  }, [hourly, i18n.language])

  const peak = chartRows.reduce((best, row) => (row.count > (best?.count ?? 0) ? row : best), null)

  if (!canAuditRead) {
    return (
      <section className="rounded-lg border border-seam bg-panel p-4">
        <State kind="locked" title={t('traffic.lockedTitle')}>
          {t('traffic.lockedDetail')}
        </State>
      </section>
    )
  }

  return (
    <section className="rounded-lg border border-seam bg-panel p-4">
      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-ink">{t('traffic.title', { hours })}</h2>
          {showActivityLink ? (
            <Link to="/activity" className="text-sm font-medium text-petrol hover:underline">
              {t('traffic.openActivity')}
            </Link>
          ) : null}
        </div>
        <Segmented
          label={t('traffic.windowLabel')}
          value={String(hours)}
          onChange={(v) => onHours(Number(v))}
          options={[
            { value: '6', label: t('traffic.window6h') },
            { value: '24', label: t('traffic.window24h') },
            { value: '72', label: t('traffic.window3d') },
            { value: '168', label: t('traffic.window7d') },
          ]}
        />
      </div>

      {firstDay ? (
        <Notice tone="info" title={t('traffic.firstDayTitle')}>
          {t('traffic.firstDayDetail')}
        </Notice>
      ) : null}

      {loading ? <State kind="skeleton" /> : null}
      {error ? (
        <State kind="error" title={t('traffic.errorTitle')} actionLabel={t('webPath.retry')} onAction={onRetry}>
          {t('traffic.errorDetail')}
        </State>
      ) : null}

      {!loading && !error ? (
        <>
          <div className="mb-4 grid gap-3 sm:grid-cols-3">
            {stats.map((row) => {
              const pct = total > 0 ? ((row.count / total) * 100).toFixed(1) : '0.0'
              return (
                <div key={row.key} className="rounded-md border border-seam bg-panel-sunk px-3 py-2">
                  <p className={`text-xs font-semibold uppercase tracking-wide ${row.tone}`}>{t(`traffic.${row.key}`)}</p>
                  <p className="mt-1 font-mono text-lg tabular-nums text-ink">{row.count.toLocaleString()}</p>
                  <p className="text-xs text-ink-slate">{t('traffic.share', { pct })}</p>
                </div>
              )
            })}
          </div>
          {chartRows.length ? (
            <div
              className="flex h-28 items-end gap-1 border-b border-seam pb-2"
              role="img"
              aria-label={t('traffic.chartAria')}
              dir={dir}
            >
              {chartRows.map((row) => (
                <div key={row.label} className="flex min-w-0 flex-1 flex-col items-center gap-1">
                  <HourBar pct={row.pct} active={row.count > 0} />
                  <span className="truncate text-[10px] text-ink-faint">{row.label}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-ink-slate">{t('traffic.noData')}</p>
          )}
          {peak ? (
            <p className="mt-2 text-xs text-ink-slate">
              {t('traffic.peak', { window: peak.label, count: peak.count.toLocaleString() })}
            </p>
          ) : null}
        </>
      ) : null}
    </section>
  )
}

/** @param {string | undefined} hour @param {string} locale */
function formatHour(hour, locale) {
  const d = new Date(hour || '')
  if (Number.isNaN(d.getTime())) return String(hour ?? '')
  return d.toLocaleString(locale, { hour: 'numeric' })
}
