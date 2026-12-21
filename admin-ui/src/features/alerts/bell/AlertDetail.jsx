import { ArrowLeftIcon, ArrowUpRightIcon, CheckIcon, ChevronLeftIcon, ChevronRightIcon, BellOffIcon } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Bdi, formatDateTimeShort } from '@/shared/ui/Bdi.jsx'
import { GROUP_TONE } from './AlertGroupHeader.jsx'
import { canSnooze } from './bellModel.js'

const BTN = cn(
  'inline-flex h-8 items-center justify-center gap-1.5 rounded-md border px-3 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50',
  FOCUS_RING,
)
const ICON_BTN = cn(
  'inline-flex size-8 items-center justify-center rounded-md border border-seam text-ink hover:bg-panel-sunk disabled:opacity-50',
  FOCUS_RING,
)

/** Only console routes are followed from a server ``link`` (never an outside URL). */
function safeRoute(link) {
  const s = String(link || '')
  return s.startsWith('/') && !s.startsWith('//') ? s : ''
}

/**
 * One alert in full (spec §3.7, drawer mode inside the bell panel).
 * Admin actions ("I'm on it", "Close with reason") only when `canAct` (server gate ``admin``);
 * otherwise view-only. Snooze is shown disabled with the reason for System / settings alerts.
 * While the store is down (`readOnly`) every action is paused.
 *
 * @param {{
 *   item: any,
 *   canAct: boolean,
 *   readOnly: boolean,
 *   position: { index: number, total: number },
 *   onPrev: () => void,
 *   onNext: () => void,
 *   onBack: () => void,
 *   actions: { ack: (id: string) => Promise<any>, close: (id: string, reason: string) => Promise<any>, snooze: (id: string, d: '1h' | '1d') => Promise<any> },
 * }} props
 */
export default function AlertDetail({ item, canAct, readOnly, position, onPrev, onNext, onBack, actions }) {
  const { t, i18n } = useTranslation()
  const titleRef = useRef(/** @type {HTMLHeadingElement | null} */ (null))
  const reasonId = useId()
  const hintId = useId()
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    titleRef.current?.focus?.()
    setReason('')
    setError('')
  }, [item?.id])

  if (!item) return null
  const sev = ['critical', 'warning', 'info'].includes(item.severity) ? item.severity : 'info'
  const snoozable = canSnooze(item)
  const route = safeRoute(item.link)
  const category = item.category ? t(`console.bell.category.${item.category}`, { defaultValue: item.category }) : ''

  /** @param {() => Promise<any>} fn */
  const run = async (fn) => {
    setBusy(true)
    setError('')
    try {
      await fn()
    } catch (e) {
      setError(t('console.bell.actionError', { message: formatApiError(e) }))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex h-full flex-col" data-alert-detail={item.id}>
      <div className="flex items-center gap-2 border-b border-seam px-4 py-2">
        <button type="button" onClick={onBack} className={cn(ICON_BTN, 'w-auto gap-1.5 px-2 text-sm')} aria-label={t('console.bell.detail.back')}>
          <ArrowLeftIcon className="size-4 rtl:rotate-180" aria-hidden />
        </button>
        <button type="button" onClick={onPrev} disabled={position.index <= 1} className={ICON_BTN} aria-label={t('console.bell.detail.prev')}>
          <ChevronLeftIcon className="size-4 rtl:rotate-180" aria-hidden />
        </button>
        <button
          type="button"
          onClick={onNext}
          disabled={position.index >= position.total}
          className={ICON_BTN}
          aria-label={t('console.bell.detail.next')}
        >
          <ChevronRightIcon className="size-4 rtl:rotate-180" aria-hidden />
        </button>
        <span className="text-xs text-ink-slate tabular-nums">
          {t('console.bell.detail.position', { index: position.index, total: position.total })}
        </span>
      </div>

      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-4 text-sm">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className={cn('rounded-sm px-1.5 py-0.5 font-semibold', sev === 'critical' ? 'bg-block-wash text-block' : sev === 'warning' ? 'bg-safe-wash text-safe' : 'bg-panel-sunk text-ink-slate')}>
            {t(`console.bell.group.${sev}`)}
          </span>
          {category ? <span className="rounded-sm bg-panel-sunk px-1.5 py-0.5 text-ink-slate">{category}</span> : null}
          {item.read === false ? <span className="rounded-sm border border-seam px-1.5 py-0.5 text-ink">{t('console.bell.newBadge')}</span> : null}
        </div>
        <h3 ref={titleRef} tabIndex={-1} className={cn('m-0 text-lg font-semibold text-ink', FOCUS_RING)}>
          <Bdi>{item.title || item.id}</Bdi>
        </h3>
        <p className="text-xs text-ink-slate">
          {t('console.bell.detail.seen', {
            first: formatDateTimeShort(item.first_seen, i18n.language) || '—',
            last: formatDateTimeShort(item.last_seen, i18n.language) || '—',
            count: Number(item.count || 1),
          })}
        </p>

        {item.summary ? (
          <section>
            <h4 className="m-0 text-[0.7rem] font-semibold tracking-wide text-ink-slate uppercase rtl:normal-case rtl:tracking-normal">
              {t('console.bell.detail.whatHappened')}
            </h4>
            <p className="mt-1 text-ink">{item.summary}</p>
          </section>
        ) : null}
        <section>
          <h4 className="m-0 text-[0.7rem] font-semibold tracking-wide text-ink-slate uppercase rtl:normal-case rtl:tracking-normal">
            {t('console.bell.detail.whatToDo')}
          </h4>
          <p className="mt-1 whitespace-pre-line text-ink">{item.what_to_do || '—'}</p>
        </section>
        <section>
          <h4 className="m-0 text-[0.7rem] font-semibold tracking-wide text-ink-slate uppercase rtl:normal-case rtl:tracking-normal">
            {t('console.bell.detail.whoIsOnIt')}
          </h4>
          <p className="mt-1 text-ink">
            {item.state === 'acknowledged' && item.acked_by
              ? t('console.bell.handledBy', { user: item.acked_by })
              : t('console.bell.detail.nobody')}
          </p>
        </section>

        {route ? (
          <Link
            to={route}
            className={cn(BTN, 'w-full border-transparent bg-primary text-primary-foreground hover:bg-primary/90')}
          >
            <ArrowUpRightIcon className="size-4 rtl:-scale-x-100" aria-hidden />
            {t('console.bell.detail.goToFix')}
          </Link>
        ) : null}

        {canAct ? (
          <div className="space-y-3 rounded-md border border-seam p-3">
            {item.state === 'open' ? (
              <button
                type="button"
                disabled={readOnly || busy}
                onClick={() => run(() => actions.ack(item.id))}
                className={cn(BTN, 'border-seam-strong bg-panel text-ink hover:bg-panel-sunk')}
              >
                <CheckIcon className="size-4" aria-hidden />
                {t('console.bell.detail.ack')}
              </button>
            ) : null}
            <div className="space-y-1">
              <label htmlFor={reasonId} className="block text-xs font-medium text-ink">
                {t('console.bell.detail.closeReasonLabel')}
              </label>
              <textarea
                id={reasonId}
                aria-describedby={hintId}
                value={reason}
                disabled={readOnly || busy}
                onChange={(e) => setReason(e.target.value)}
                rows={2}
                className={cn('w-full rounded-md border border-ink-faint bg-panel px-2 py-1 text-sm text-ink', FOCUS_RING)}
              />
              <p id={hintId} className="text-[0.7rem] text-ink-slate">
                {t('console.bell.detail.closeHint')}
              </p>
              <button
                type="button"
                disabled={readOnly || busy || !reason.trim()}
                onClick={() => run(() => actions.close(item.id, reason.trim()))}
                className={cn(BTN, 'border-seam-strong bg-panel text-ink hover:bg-panel-sunk')}
              >
                {t('console.bell.detail.closeWithReason')}
              </button>
            </div>
          </div>
        ) : (
          <p className="rounded-md bg-panel-sunk p-3 text-xs text-ink-slate">{t('console.bell.detail.viewOnly')}</p>
        )}

        <div className="space-y-1">
          <div className="flex flex-wrap gap-2">
            {(/** @type {const} */ (['1h', '1d'])).map((d) => (
              <button
                key={d}
                type="button"
                disabled={!snoozable || readOnly || busy}
                aria-describedby={!snoozable ? `${hintId}-snooze` : undefined}
                onClick={() => run(() => actions.snooze(item.id, d))}
                className={cn(BTN, 'border-seam-strong bg-panel text-ink hover:bg-panel-sunk')}
              >
                <BellOffIcon className="size-4" aria-hidden />
                {d === '1h' ? t('console.bell.snooze1h') : t('console.bell.snooze1d')}
              </button>
            ))}
          </div>
          {!snoozable ? (
            <p id={`${hintId}-snooze`} className="text-[0.7rem] text-ink-slate">
              {t('console.bell.detail.snoozeNotSystem')}
            </p>
          ) : null}
          <p className="text-[0.7rem] text-ink-slate">{t('console.bell.detail.personalNote')}</p>
        </div>

        {error ? (
          <p role="alert" className="text-xs text-block">
            {error}
          </p>
        ) : null}
      </div>
    </div>
  )
}

