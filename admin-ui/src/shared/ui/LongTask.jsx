import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  CircleCheckIcon,
  CircleSlashIcon,
  CircleXIcon,
  HourglassIcon,
  InfoIcon,
  LoaderIcon,
  TriangleAlertIcon,
} from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { cn } from '@/lib/utils'

/** @param {{ unit?: string, done?: number, total?: number | null } | null | undefined} measure @param {string} state */
export function progressPercent(measure, state) {
  if (!measure || measure.total == null || measure.total === '') return null
  const total = Number(measure.total)
  const done = Number(measure.done || 0)
    if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(done)) return null
  let pct = Math.floor((done * 100) / total)
  if (pct > 100) pct = 100
  if (state !== 'done' && pct >= 100) pct = 99
  return pct
}

/** @param {any} measure @param {string} state @param {(k: string, p?: object) => string} t */
export function formatMeasureText(measure, state, t) {
  if (!measure) return t('common.longTask.notMeasured')
  const unit = measure.unit || ''
  const unitLabel = t(`common.longTask.unit.${unit}`, { defaultValue: unit })
  if (measure.total == null) {
    return t('common.longTask.countOnly', { done: measure.done ?? 0, unit: unitLabel })
  }
  const pct = progressPercent(measure, state)
  if (pct == null) return t('common.longTask.notMeasured')
  const pctLabel = new Intl.NumberFormat(undefined, {
    style: 'percent',
    maximumFractionDigits: 0,
    numberingSystem: 'latn',
  }).format(pct / 100)
  return t('common.longTask.measured', {
    done: measure.done,
    total: measure.total,
    unit: unitLabel,
    pct: pctLabel,
  })
}

/**
 * Pure helper for §7.2 live-region tests: announce state/step/25% changes, never ticks.
 * A tick that leaves state/step/pct unchanged returns '' honestly (no special-case flag).
 * @param {object} task
 * @param {{ prevState?: string, prevStep?: number, prevPctBucket?: number }} prev
 */
export function liveAnnouncement(task, prev = {}) {
  const parts = []
  if (prev.prevState && prev.prevState !== task.state) {
    parts.push(String(task.state || ''))
  }
  const stepIdx = (task.steps || []).findIndex((s) => s.state === 'current')
  if (prev.prevStep != null && stepIdx >= 0 && stepIdx !== prev.prevStep) {
    parts.push(`step ${stepIdx + 1}`)
  }
  const pct = progressPercent(task.measure, task.state)
  const bucket = pct == null ? prev.prevPctBucket : Math.floor(pct / 25)
  if (pct != null && prev.prevPctBucket != null && bucket !== prev.prevPctBucket) {
    parts.push(`${bucket * 25}%`)
  }
  if (!prev.prevState && task.state) parts.push(String(task.state))
  return parts.join(' ')
}

function stateChipTone(state) {
  if (state === 'done') return 'allow'
  if (state === 'failed') return 'block'
  if (state === 'waiting') return 'safe'
  if (state === 'cancelled') return 'neutral'
  return 'accent'
}

function StateIcon({ state, stale }) {
  const className = cn('size-5 shrink-0', state === 'running' && !stale && 'animate-spin')
  if (state === 'done') return <CircleCheckIcon className={cn(className, 'text-[var(--verdict-allow)]')} aria-hidden />
  if (state === 'failed') return <CircleXIcon className={cn(className, 'text-[var(--verdict-block)]')} aria-hidden />
  if (state === 'cancelled') return <CircleSlashIcon className={cn(className, 'text-[var(--ink-faint)]')} aria-hidden />
  if (state === 'waiting') return <HourglassIcon className={cn(className, 'text-[var(--verdict-safe)]')} aria-hidden />
  return <LoaderIcon className={cn(className, 'text-[var(--petrol)]')} style={{ animationDuration: '1.2s' }} aria-hidden />
}

function resolveTitle(task, t) {
  const title = task.title
  if (title && typeof title === 'object' && title.key) return t(title.key, { ...(title.params || {}), defaultValue: title.key })
  if (typeof title === 'string') return title
  return task.kind || task.id
}

function resolveNow(task, t) {
  const now = task.now
  if (now && typeof now === 'object' && now.key) return t(now.key, { ...(now.params || {}), defaultValue: now.key })
  return ''
}

function formatElapsed(startedAt, endedAt, nowMs) {
  const start = Date.parse(startedAt || '')
  if (!Number.isFinite(start)) return '00:00'
  const end = endedAt ? Date.parse(endedAt) : nowMs
  const sec = Math.max(0, Math.floor(((Number.isFinite(end) ? end : nowMs) - start) / 1000))
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = sec % 60
  if (h >= 24) {
    const d = Math.floor(h / 24)
    return `${d}d ${h % 24}h`
  }
  if (h > 0) return `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

/**
 * Long task part (§2). Prop: task record (§4.6) + size card|page|row.
 * @param {{ task: object, size?: 'card'|'page'|'row', connectionLost?: boolean, onCancel?: () => void, onTryAgain?: () => void, onCheckAgain?: () => void, onOpenLogs?: () => void }} props
 */
export function LongTask({
  task,
  size = 'card',
  connectionLost = false,
  onCancel,
  onTryAgain,
  onCheckAgain,
  onOpenLogs,
}) {
  const { t, i18n } = useTranslation()
  const titleId = useId()
  const [nowMs, setNowMs] = useState(() => Date.now())
  const prevRef = useRef({ state: task.state, step: 0, pctBucket: 0 })
  const [announce, setAnnounce] = useState('')
  const rtl =
    String(i18n.language || '')
      .toLowerCase()
      .startsWith('ar') || String(i18n.dir?.(i18n.language) || '').toLowerCase() === 'rtl'
  const state = task.state || 'running'
  const stale =
    state === 'running' &&
    Date.now() - Date.parse(task.updated_at || task.started_at || '') > 60_000
  const steps = Array.isArray(task.steps) ? task.steps : []
  const stepIdx = steps.findIndex((s) => s.state === 'current')
  const stepN = stepIdx >= 0 ? stepIdx + 1 : Math.max(1, steps.filter((s) => s.state === 'done').length + 1)
  const stepM = steps.length
  const pct = progressPercent(task.measure, state)
  const measured = task.measure && task.measure.total != null
  const leave = Array.isArray(task.leave) ? task.leave : []

  useEffect(() => {
    if (state !== 'running' && state !== 'waiting') return undefined
    const id = setInterval(() => setNowMs(Date.now()), 1000)
    return () => clearInterval(id)
  }, [state])

  useEffect(() => {
    const step = stepIdx >= 0 ? stepIdx : 0
    const bucket = pct == null ? prevRef.current.pctBucket : Math.floor(pct / 25)
    const text = liveAnnouncement(task, {
      prevState: prevRef.current.state,
      prevStep: prevRef.current.step,
      prevPctBucket: prevRef.current.pctBucket,
    })
    if (text) setAnnounce(text)
    prevRef.current = { state, step, pctBucket: bucket }
  }, [state, stepIdx, pct, task])

  const elapsed = formatElapsed(task.started_at, task.ended_at, nowMs)
  const elapsedLabel =
    state === 'running' || state === 'waiting'
      ? t('common.longTask.elapsed', { time: elapsed })
      : t('common.longTask.took', { time: elapsed })

  const chipLabel =
    state === 'waiting'
      ? t('common.longTask.state.waiting', {
          thing: task.waiting_on?.params?.thing || t(task.waiting_on?.key || '', task.waiting_on?.params || {}),
        })
      : t(`common.longTask.state.${state}`, { defaultValue: state })

  const barFill =
    state === 'failed'
      ? 'var(--progress-failed)'
      : state === 'waiting'
        ? 'var(--progress-waiting)'
        : state === 'done'
          ? 'var(--progress-done)'
          : 'var(--progress-running)'

  const showBar = state === 'running' || state === 'waiting' || (state === 'done' && size === 'card')
  const stripe =
    state === 'failed'
      ? 'border-[var(--verdict-block)] border-s-[3px] border-s-[var(--verdict-block)]'
      : state === 'waiting'
        ? 'border-s-[3px] border-s-[var(--verdict-safe)]'
        : ''

  const body = (
    <div
      role="group"
      aria-labelledby={titleId}
      aria-busy={state === 'running' || state === 'waiting' ? 'true' : undefined}
      data-long-task-size={size}
      data-long-task-state={state}
      className={cn(
        'w-full min-w-[320px] max-w-[720px] rounded-lg border border-seam bg-panel text-ink',
        size === 'card' && 'p-4',
        size === 'page' && 'p-5',
        size === 'row' && 'flex min-h-14 items-center gap-3 border-0 bg-transparent p-0',
        stripe,
      )}
    >
      <p className="sr-only" role="status" aria-live="polite">
        {announce}
      </p>
      {size === 'row' ? (
        <>
          <Chip tone={stateChipTone(state)}>{chipLabel}</Chip>
          <div className="min-w-0 flex-1">
            <div id={titleId} className="truncate text-sm font-medium">
              {resolveTitle(task, t)}
            </div>
            <div className="truncate text-xs text-ink-slate">{resolveNow(task, t)}</div>
          </div>
          <div className="text-xs tabular-nums text-ink-slate" aria-hidden>
            {elapsedLabel}
          </div>
          {measured ? (
            <div
              data-long-task-bar
              data-bar-dir={rtl ? 'rtl' : 'ltr'}
              className="h-1 w-24 overflow-hidden rounded-sm bg-[var(--progress-track)]"
              style={{ direction: rtl ? 'rtl' : 'ltr' }}
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={Number(task.measure.total)}
              aria-valuenow={Number(task.measure.done || 0)}
            >
              <div className="h-full" style={{ width: `${pct ?? 0}%`, background: barFill }} />
            </div>
          ) : null}
        </>
      ) : (
        <div className="flex flex-col gap-2">
          <div className="flex items-start justify-between gap-3">
            <div className="flex min-w-0 items-start gap-2">
              <StateIcon state={state} stale={stale} />
              <div className="min-w-0">
                <div id={titleId} className="text-[15px] font-semibold leading-tight">
                  {resolveTitle(task, t)}
                </div>
                <div className="mt-1">
                  <Chip tone={stateChipTone(state)}>{chipLabel}</Chip>
                </div>
              </div>
            </div>
            <div className="shrink-0 text-[13px] tabular-nums text-ink-slate" aria-hidden>
              {elapsedLabel}
            </div>
          </div>
          <p className={cn('text-[13px]', state === 'failed' ? 'text-ink' : 'text-ink-slate')}>
            {stale ? t('common.longTask.stale', { time: '60s' }) : resolveNow(task, t)}
          </p>
          {connectionLost ? <p className="text-[13px] text-ink-slate">{t('common.longTask.connectionLost')}</p> : null}
          {stepM >= 2 ? (
            <p className="text-[13px] font-medium">
              {t('common.longTask.step', {
                n: stepN,
                m: stepM,
                name: steps[stepIdx]?.name?.key
                  ? t(steps[stepIdx].name.key, steps[stepIdx].name.params || {})
                  : '',
              })}
            </p>
          ) : null}
          {showBar ? (
            <div
              data-long-task-bar
              data-bar-dir={rtl ? 'rtl' : 'ltr'}
              className={cn('overflow-hidden rounded-[3px] bg-[var(--progress-track)]', size === 'page' ? 'h-2' : 'h-1.5')}
              style={{ direction: rtl ? 'rtl' : 'ltr' }}
              role="progressbar"
              aria-valuemin={measured ? 0 : undefined}
              aria-valuemax={measured ? Number(task.measure.total) : undefined}
              aria-valuenow={measured ? Number(task.measure.done || 0) : undefined}
              aria-valuetext={
                measured
                  ? formatMeasureText(task.measure, state, t)
                  : t('common.longTask.notMeasured')
              }
            >
              {measured ? (
                <div className="h-full transition-[width]" style={{ width: `${pct ?? 0}%`, background: barFill }} />
              ) : (
                <div
                  className="h-full w-[30%] animate-pulse"
                  style={{ background: barFill }}
                  data-indeterminate="true"
                />
              )}
            </div>
          ) : null}
          {(state === 'running' || state === 'waiting') && (
            <p className="text-xs tabular-nums text-ink-slate">{formatMeasureText(task.measure, state, t)}</p>
          )}
          {(state === 'running' || state === 'waiting') && leave.includes('page_ok') ? (
            <p className="flex items-start gap-1 text-xs text-ink-slate">
              <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden />
              {t('common.longTask.leave.pageOk')}
            </p>
          ) : null}
          {(state === 'running' || state === 'waiting') && leave.includes('page_stay') ? (
            <p className="flex items-start gap-1 text-xs text-ink-slate">
              <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden />
              {t('common.longTask.leave.pageStay', { what: resolveTitle(task, t) })}
            </p>
          ) : null}
          {state === 'running' && leave.includes('no_power_off') ? (
            <p className="flex items-start gap-1 text-xs font-semibold text-[var(--verdict-safe)]">
              <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden />
              {t('common.longTask.leave.noPowerOff')}
            </p>
          ) : null}
          {state === 'failed' && task.error ? (
            <div role="alert" className="space-y-1">
              {task.error.next ? (
                <p className="text-[13px] font-semibold">
                  {t('common.longTask.next', {
                    next: t(task.error.next.key || '', task.error.next.params || {}),
                  })}
                </p>
              ) : null}
              {task.error.log_path ? (
                <p className="text-xs">
                  {t('common.longTask.log', { path: '' })}
                  <MonoText>{task.error.log_path}</MonoText>
                </p>
              ) : null}
              <details>
                <summary className="cursor-pointer text-xs">{t('common.longTask.techDetails')}</summary>
                <pre className="mt-1 max-h-24 overflow-auto font-mono text-xs whitespace-pre-wrap">
                  {task.error.detail}
                </pre>
              </details>
            </div>
          ) : null}
          <div className="mt-1 flex flex-wrap items-center justify-between gap-2 border-t border-seam pt-3">
            <p className="text-xs text-[var(--ink-faint)]">
              {task.started_by === 'appliance'
                ? t('common.longTask.startedBySystem', { time: task.started_at })
                : t('common.longTask.startedBy', { who: task.started_by, time: task.started_at })}
            </p>
            <div className="flex flex-wrap gap-2">
              {onOpenLogs ? (
                <Button type="button" variant="ghost" onClick={onOpenLogs}>
                  {t('common.longTask.openLogs')}
                </Button>
              ) : null}
              {task.cancellable && onCancel ? (
                <Button type="button" variant="ghost" onClick={onCancel}>
                  {t('common.longTask.cancel')}
                </Button>
              ) : null}
              {state === 'waiting' && onCheckAgain ? (
                <Button type="button" variant="secondary" onClick={onCheckAgain}>
                  {t('common.longTask.checkAgain')}
                </Button>
              ) : null}
              {state === 'failed' && onTryAgain ? (
                <Button type="button" variant="secondary" onClick={onTryAgain}>
                  {t('common.longTask.tryAgain')}
                </Button>
              ) : null}
            </div>
          </div>
          {size === 'page' && steps.length > 0 ? (
            <ol className="mt-3 space-y-1 border-t border-seam pt-3">
              {steps.map((step, i) => (
                <li key={i} className="text-sm" data-step-state={step.state}>
                  {step.name?.key ? t(step.name.key, step.name.params || {}) : `Step ${i + 1}`}
                </li>
              ))}
            </ol>
          ) : null}
        </div>
      )}
    </div>
  )

  if (size === 'page' && (leave.includes('page_ok') || leave.includes('no_power_off'))) {
    return (
      <div className="space-y-3">
        {leave.includes('no_power_off') ? <Notice tone="warning">{t('common.longTask.leave.noPowerOff')}</Notice> : null}
        {leave.includes('page_ok') ? <Notice tone="info">{t('common.longTask.leave.pageOk')}</Notice> : null}
        {body}
      </div>
    )
  }
  return body
}

export default LongTask
