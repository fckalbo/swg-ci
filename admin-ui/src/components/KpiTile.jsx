import { CircleAlertIcon, CircleDashedIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { cn } from '@/lib/utils'
import { Bdi, formatTime } from '@/shared/ui/Bdi.jsx'

const dots = {
  default: 'bg-ink-faint',
  success: 'bg-allow',
  ok: 'bg-allow',
  danger: 'bg-block',
  critical: 'bg-block',
  warning: 'bg-safe',
  brand: 'bg-ink-faint',
}

/** Visible focus ring (spec §2.3 item 2): solid 2 px ring with a 2 px offset (not the 50 % ring). */
export const FOCUS_RING =
  'focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring focus-visible:outline-offset-2'

/**
 * Plain name of a data source ("Database", "Prometheus", "Live check", "Licence file").
 * @param {string | undefined} source
 * @param {(k: string, o?: object) => string} t
 */
export function sourceLabel(source, t) {
  if (!source) return ''
  const key = source === 'live-check' ? 'probe' : source
  return t(`console.source.${key}`, { defaultValue: source })
}

/**
 * Summary figure. Health uses the verdict colours; there is no coloured side stripe.
 *
 * W8 states (spec §3.1): `empty` is measured and truly 0; `not-measured` never shows a number
 * (the server reason sits behind "Why?"); `error` keeps the label and offers Retry; `stale` keeps
 * the last value with "as of HH:MM". The tile names its `source`.
 * Without `state` the tile renders as before (value + hint).
 *
 * @param {{
 *   label: string,
 *   value?: string | number | import('react').ReactNode,
 *   hint?: import('react').ReactNode,
 *   icon?: import('react').ReactNode,
 *   tone?: 'default' | 'success' | 'danger' | 'warning' | 'brand' | 'critical' | 'ok',
 *   state?: 'default' | 'loading' | 'empty' | 'error' | 'not-measured' | 'stale',
 *   source?: 'database' | 'prometheus' | 'live-check' | 'probe' | 'licence',
 *   asOf?: string | number | null,
 *   href?: string,
 *   reason?: string,
 *   errorText?: string,
 *   onRetry?: () => void,
 *   bare?: boolean,
 *   className?: string,
 * }} props
 */
export function KpiTile({
  label,
  value,
  hint,
  icon,
  tone = 'default',
  state,
  source,
  asOf,
  href,
  reason,
  errorText,
  onRetry,
  bare = false,
  className,
}) {
  const { t, i18n } = useTranslation()
  const s = state || 'default'
  const notMeasured = s === 'not-measured'
  const time = asOf ? formatTime(asOf, i18n.language) : ''
  const src = sourceLabel(source, t)
  const meta = src && time ? t('console.metaLine', { source: src, time }) : src || (time ? t('console.asOf', { time }) : '')

  let main
  if (s === 'loading') {
    main = (
      <div aria-busy="true">
        <div className="mt-2 h-8 w-28 animate-pulse rounded bg-panel-sunk" aria-hidden />
        <p className="mt-2 text-xs text-ink-slate">{t('console.kpi.loading')}</p>
      </div>
    )
  } else if (s === 'error') {
    main = (
      <div>
        <p className="mt-2 flex items-center gap-1.5 text-base font-semibold text-block">
          <CircleAlertIcon className="size-4" aria-hidden />
          {t('console.kpi.couldNotLoad')}
        </p>
        <p className="mt-1 text-xs text-ink-slate">{errorText || t('console.kpi.restWorks')}</p>
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className={cn('mt-2 rounded-sm text-xs font-medium text-petrol underline-offset-4 hover:underline', FOCUS_RING)}
          >
            {t('console.kpi.retry')}
          </button>
        ) : null}
      </div>
    )
  } else if (notMeasured) {
    main = (
      <div>
        <p className="mt-2 flex items-center gap-1.5 text-base font-semibold text-ink-slate">
          <CircleDashedIcon className="size-4" aria-hidden />
          {t('console.kpi.notMeasured')}
        </p>
        <p className="mt-1 text-xs text-ink-slate">{t('console.kpi.notMeasuredBody')}</p>
      </div>
    )
  } else {
    const shown = s === 'empty' ? 0 : value
    const shownHint = hint || (s === 'empty' ? t('console.kpi.measuredEmpty') : null)
    main = (
      <div>
        <p className="mt-2 text-[2rem] leading-none font-light text-ink tabular-nums" data-kpi-value>
          {typeof shown === 'number' ? <Bdi ltr>{String(shown)}</Bdi> : shown}
        </p>
        {shownHint ? <p className="mt-2 text-xs text-ink-slate">{shownHint}</p> : null}
      </div>
    )
  }

  return (
    <div
      data-state={s}
      className={cn(
        !bare && 'rounded-lg border bg-panel p-5 text-ink',
        !bare && (notMeasured ? 'border-dashed border-not-measured-stroke bg-not-measured-wash' : 'border-seam'),
        className,
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          {label ? (
          <p className="flex items-center gap-2 text-[0.75rem] font-medium text-ink-slate">
            {!notMeasured && s !== 'error' ? (
              <span className={cn('size-2 rounded-full', dots[tone] || dots.default)} aria-hidden />
            ) : null}
            {href ? (
              <Link to={href} className={cn('rounded-sm hover:underline', FOCUS_RING)}>
                {label}
              </Link>
            ) : (
              label
            )}
          </p>
          ) : null}
          <div data-kpi-main>{main}</div>
          {meta ? (
            <p className="mt-2 text-[0.7rem] text-ink-faint" data-kpi-source>
              {meta}
            </p>
          ) : null}
          {notMeasured && reason ? (
            <details className="mt-1 text-[0.7rem] text-ink-slate">
              <summary className={cn('cursor-pointer rounded-sm font-medium text-petrol', FOCUS_RING)}>
                {t('console.kpi.why')}
              </summary>
              <p className="mt-1">{reason}</p>
            </details>
          ) : null}
        </div>
        {icon ? <div className="shrink-0 text-ink-slate">{icon}</div> : null}
      </div>
    </div>
  )
}
