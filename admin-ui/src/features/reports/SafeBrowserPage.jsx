import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  createRbiSession,
  destroyRbiSession,
  getRbiSessions,
  getRbiStatus,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import {
  normalizeRbiOverview,
  rbiApiErrorKind,
  rbiCapacityReason,
  rbiSessionId,
} from '@/features/reports/lib/rbiCapacity.js'
import { describeRbiOverflow } from '@/features/reports/lib/rbiOverflow.js'
import { KSAR_SELECT_CLASS } from '@/features/reports/lib/selectClass.js'
import { browserOptionsFromImages } from '@/features/rbi/browserOptions.js'
import { useAuth } from '@/app/AuthContext.jsx'

const DURATION_PRESETS = [15, 30, 60]

function formatRemaining(seconds) {
  if (seconds == null) return '—'
  const s = Math.max(0, Number(seconds) || 0)
  const m = Math.floor(s / 60)
  const r = s % 60
  if (m >= 60) {
    const h = Math.floor(m / 60)
    const mm = m % 60
    return `${h}h ${mm}m`
  }
  return `${m}m ${String(r).padStart(2, '0')}s`
}

function launchErrorMessage(err, t) {
  const kind = rbiApiErrorKind(err)
  if (kind === 'unavailable') return t('safeBrowser.errorUnavailable')
  if (kind === 'forbidden') return t('safeBrowser.errorForbidden')
  if (kind === 'capacity') {
    const reason = rbiCapacityReason(err)
    return reason ? t('safeBrowser.errorCapacityReason', { reason }) : t('safeBrowser.errorCapacity')
  }
  return formatApiError(err)
}

/**
 * W9 Goblin hold bell: the Goblin hold the stack start recorded, when the status API names it
 * (cause goblin_hold_recorded). Advice: a hold that was recorded, then its steps; never the cause now.
 * RULING (CTO) W9 HOLD-BELL OWN_STOP: `stopFailed` only for the exact own_stop values that mean the old
 * safe browser may still run; only those show while the remote browser answers.
 * @param {Record<string, unknown> | null | undefined} raw
 */
const GOBLIN_OWN_STOP_FAILED = new Set(['stop_failed', 'list_failed', 'project_unknown'])
function recordedGoblinHold(raw) {
  if (!raw || raw.cause !== 'goblin_hold_recorded') return null
  const hold = raw.hold
  if (!hold || typeof hold !== 'object') return null
  const since = typeof hold.since === 'string' ? hold.since.trim() : ''
  const steps = typeof hold.admin_steps === 'string' ? hold.admin_steps.trim() : ''
  const stopFailed = typeof hold.own_stop === 'string' && GOBLIN_OWN_STOP_FAILED.has(hold.own_stop)
  // FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: the commands only under the support label.
  const support = typeof hold.support_steps === 'string' ? hold.support_steps.trim() : ''
  return since && steps ? { since, steps, stopFailed, support } : null
}

export default function SafeBrowserPage() {
  const { t } = useTranslation('reports')
  const { isAdmin } = useAuth()
  const qc = useQueryClient()
  const toast = useToast()
  const [url, setUrl] = useState('')
  const [browser, setBrowser] = useState('firefox')
  const [duration, setDuration] = useState('30')
  const [endId, setEndId] = useState(null)
  // Launch / end are admin write paths; soc_analyst may only read history.
  const canWriteSessions = Boolean(isAdmin)

  const statusQ = useQuery({ queryKey: ['rbi-status'], queryFn: getRbiStatus, refetchInterval: 15_000 })
  const sessionsQ = useQuery({
    queryKey: ['rbi-sessions'],
    queryFn: () => getRbiSessions({ includeDestroyed: false }),
    refetchInterval: 10_000,
  })

  const capacity = useMemo(() => normalizeRbiOverview(statusQ.data), [statusQ.data])
  const overflow = describeRbiOverflow({ ...statusQ.data, overflow_action: capacity.overflowAction })
  const browserOptions = useMemo(
    () => browserOptionsFromImages(statusQ.data?.images || []),
    [statusQ.data?.images],
  )

  const maxSessions = capacity.maxSessions
  const capacityKnown = maxSessions != null
  const active = capacity.active
  const remaining = capacity.remaining
  const remainingKnown = remaining != null
  const allBusy = capacity.available && capacityKnown && remainingKnown && remaining <= 0
  const serviceDown = !capacity.available
  const recordedHold = recordedGoblinHold(statusQ.data)
  const goblinHold = serviceDown ? recordedHold : null
  // The old safe browser may still run while it answers (the hold could not stop it).
  const goblinStillRunning = !serviceDown && recordedHold?.stopFailed ? recordedHold : null

  const capacityLine =
    capacityKnown && maxSessions != null
      ? t('safeBrowser.kpiCapacityValue', { active, max: maxSessions })
      : t('safeBrowser.capacityUnknown')
  const remainingLine =
    remainingKnown && remaining != null ? t('safeBrowser.kpiRemainingValue', { remaining }) : t('safeBrowser.capacityUnknown')

  const isolationHonesty = capacity.filtered ? t('safeBrowser.honestyFiltered') : t('safeBrowser.honestyUnfiltered')

  const createMut = useMutation({
    mutationFn: () =>
      createRbiSession({
        url: url.trim() || undefined,
        browser,
        duration_minutes: Number(duration) || 30,
      }),
    onSuccess: (data) => {
      toast(data?.reused ? t('safeBrowser.launchReused') : t('safeBrowser.launchOk'))
      void qc.invalidateQueries({ queryKey: ['rbi-sessions'] })
      void qc.invalidateQueries({ queryKey: ['rbi-status'] })
    },
  })

  const destroyMut = useMutation({
    mutationFn: (sessionId) => destroyRbiSession(sessionId),
    onSuccess: () => {
      toast(t('safeBrowser.endOk'))
      setEndId(null)
      void qc.invalidateQueries({ queryKey: ['rbi-sessions'] })
      void qc.invalidateQueries({ queryKey: ['rbi-status'] })
    },
  })

  const sessions = sessionsQ.data?.sessions || []

  function purposeLabel(purpose) {
    const key = `safeBrowser.purpose_${purpose || 'admin'}`
    return t(key, { defaultValue: purpose || 'admin' })
  }

  const busyReason = capacity.reason

  return (
    <StandardPage title={t('safeBrowser.title')} subtitle={t('safeBrowser.subtitle')} honesty={isolationHonesty}>
      {statusQ.isPending ? <State kind="skeleton" title={t('safeBrowser.loading')} /> : null}
      {statusQ.isError ? (
        <State kind="error" title={t('safeBrowser.statusError')}>
          {formatApiError(statusQ.error)}
        </State>
      ) : null}

      {serviceDown ? (
        <Notice tone="warning" title={t('safeBrowser.downTitle')}>
          {t('safeBrowser.downBody')}
          {goblinHold && !goblinHold.stopFailed ? (
            <>
              <span className="mt-1 block">{t('safeBrowser.downHoldRecorded', { since: goblinHold.since })}</span>
              <span className="mt-1 block">{t('safeBrowser.downHoldSteps', { steps: goblinHold.steps })}</span>
            </>
          ) : null}
          {goblinHold?.stopFailed ? (
            <>
              <span className="mt-1 block">{t('safeBrowser.holdStopFailed', { since: goblinHold.since })}</span>
              <span className="mt-1 block">{t('safeBrowser.holdStopFailedSteps', { steps: goblinHold.steps })}</span>
            </>
          ) : null}
          {goblinHold?.support ? (
            <span className="mt-1 block text-xs text-ink-slate">
              {t('safeBrowser.holdSupportSteps', { commands: goblinHold.support })}
            </span>
          ) : null}
        </Notice>
      ) : null}

      {goblinStillRunning ? (
        <Notice tone="warning" title={t('safeBrowser.holdStopFailedTitle')}>
          <span className="block">{t('safeBrowser.holdStopFailed', { since: goblinStillRunning.since })}</span>
          <span className="mt-1 block">{t('safeBrowser.holdStopFailedSteps', { steps: goblinStillRunning.steps })}</span>
          {goblinStillRunning.support ? (
            <span className="mt-1 block text-xs text-ink-slate">
              {t('safeBrowser.holdSupportSteps', { commands: goblinStillRunning.support })}
            </span>
          ) : null}
        </Notice>
      ) : null}

      {allBusy ? (
        <Notice
          tone="warning"
          title={
            busyReason
              ? t('safeBrowser.busyTitleReason', { reason: busyReason })
              : t('safeBrowser.busyTitle', { active, max: capacityKnown ? maxSessions : '—' })
          }
        >
          {overflow.isDegrade
            ? t('safeBrowser.busyDegrade')
            : overflow.isUnknown
              ? t('safeBrowser.busyUnknown')
              : t('safeBrowser.busyPage')}
        </Notice>
      ) : null}

      {statusQ.isSuccess && !serviceDown ? (
        <Notice tone="info" title={t('safeBrowser.overflowHonestyTitle')}>
          {t('safeBrowser.overflowHonestyBody')}
        </Notice>
      ) : null}

      {statusQ.isSuccess ? (
        <dl className="grid gap-3 sm:grid-cols-3">
          <div className="rounded-lg border border-seam bg-panel p-4">
            <dt className="text-xs text-ink-slate">{t('safeBrowser.kpiActive')}</dt>
            <dd className="text-2xl font-semibold tabular-nums text-ink">{active}</dd>
          </div>
          <div className="rounded-lg border border-seam bg-panel p-4">
            <dt className="text-xs text-ink-slate">{t('safeBrowser.kpiCapacity')}</dt>
            <dd className="text-2xl font-semibold tabular-nums text-ink">{capacityLine}</dd>
          </div>
          <div className="rounded-lg border border-seam bg-panel p-4">
            <dt className="text-xs text-ink-slate">{t('safeBrowser.kpiRemaining')}</dt>
            <dd className="text-2xl font-semibold tabular-nums text-ink">{remainingLine}</dd>
          </div>
          <div className="rounded-lg border border-seam bg-panel p-4 sm:col-span-3">
            <dt className="text-xs text-ink-slate">{t('safeBrowser.kpiDefault')}</dt>
            <dd className="text-lg font-semibold tabular-nums text-ink">
              {capacity.defaultDurationMinutes
                ? t('safeBrowser.minutes', { count: capacity.defaultDurationMinutes })
                : '—'}
            </dd>
          </div>
        </dl>
      ) : null}

      {canWriteSessions ? (
        <article className="rounded-lg border border-seam bg-panel p-4">
          <h2 className="text-base font-semibold text-ink">{t('safeBrowser.launchTitle')}</h2>
          <form
            className="mt-3 flex flex-col gap-3"
            onSubmit={(e) => {
              e.preventDefault()
              createMut.mutate()
            }}
          >
            <Field id="rbi-url" label={t('safeBrowser.urlLabel')} value={url} onChange={(e) => setUrl(e.target.value)} placeholder={t('safeBrowser.urlPlaceholder')} />
            <div className="flex flex-wrap gap-4">
              <div className="min-w-[10rem] flex-1">
                <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rbi-browser">
                  {t('safeBrowser.browserLabel')}
                </label>
                <select id="rbi-browser" className={KSAR_SELECT_CLASS} value={browser} onChange={(e) => setBrowser(e.target.value)}>
                  {browserOptions.length === 0 ? (
                    <option value="" disabled>
                      —
                    </option>
                  ) : (
                    browserOptions.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))
                  )}
                </select>
              </div>
              <div className="min-w-[8rem]">
                <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rbi-duration">
                  {t('safeBrowser.durationLabel')}
                </label>
                <select id="rbi-duration" className={KSAR_SELECT_CLASS} value={duration} onChange={(e) => setDuration(e.target.value)}>
                  {DURATION_PRESETS.map((m) => (
                    <option key={m} value={String(m)}>
                      {t('safeBrowser.minutes', { count: m })}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <Button
              type="submit"
              disabled={serviceDown || allBusy || createMut.isPending || (remainingKnown && remaining <= 0)}
            >
              {createMut.isPending ? t('safeBrowser.launching') : t('safeBrowser.launch')}
            </Button>
            {createMut.isError ? <p className="text-sm text-block">{launchErrorMessage(createMut.error, t)}</p> : null}
          </form>
        </article>
      ) : null}

      <Table className="mt-4">
        <TableFrame label={t('safeBrowser.sessionsTitle')}>
          <TableHead>
            <tr>
              <TableCell header>{t('safeBrowser.colBrowser')}</TableCell>
              <TableCell header>{t('safeBrowser.colWho')}</TableCell>
              <TableCell header>{t('safeBrowser.colUrl')}</TableCell>
              <TableCell header>{t('safeBrowser.colRemaining')}</TableCell>
              {canWriteSessions ? (
                <TableCell header className="text-end">
                  {t('safeBrowser.colActions')}
                </TableCell>
              ) : null}
            </tr>
          </TableHead>
          <tbody>
            {sessionsQ.isPending ? (
              <TableRow>
                <TableCell colSpan={canWriteSessions ? 5 : 4}>
                  <State kind="skeleton" title={t('safeBrowser.sessionsLoading')} />
                </TableCell>
              </TableRow>
            ) : sessions.length === 0 ? (
              <TableRow>
                <TableCell colSpan={canWriteSessions ? 5 : 4}>
                  <State kind="empty" title={t('safeBrowser.sessionsEmpty')} />
                </TableCell>
              </TableRow>
            ) : (
              sessions.map((s, idx) => {
                const sid = rbiSessionId(s)
                const rowKey = sid || `row-${idx}`
                return (
                  <TableRow key={rowKey}>
                    <TableCell>
                      {s.reused ? (
                        <span className="block text-xs text-ink-slate">{t('safeBrowser.sessionReusedBadge')}</span>
                      ) : null}
                      {s.image_name || s.engine || '—'}
                    </TableCell>
                    <TableCell>{purposeLabel(s.purpose)}</TableCell>
                    <TableCell host className="max-w-[14rem] truncate">
                      {s.target_url || t('safeBrowser.noUrl')}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{formatRemaining(s.remaining_seconds)}</TableCell>
                    {canWriteSessions ? (
                      <TableCell className="text-end">
                        <div className="flex flex-wrap justify-end gap-1">
                          {s.connect_url ? (
                            <a
                              href={s.connect_url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex min-h-8 items-center rounded-md border border-seam-strong bg-panel px-3 text-xs font-medium text-ink hover:bg-panel-sunk"
                            >
                              {t('safeBrowser.open')}
                            </a>
                          ) : null}
                          {sid ? (
                            <Button size="sm" variant="danger" onClick={() => setEndId(sid)}>
                              {t('safeBrowser.end')}
                            </Button>
                          ) : null}
                        </div>
                      </TableCell>
                    ) : null}
                  </TableRow>
                )
              })
            )}
          </tbody>
        </TableFrame>
      </Table>

      {canWriteSessions ? (
        <Dialog
          open={Boolean(endId)}
          title={t('safeBrowser.endTitle')}
          description={t('safeBrowser.endBody')}
          danger
          onClose={() => setEndId(null)}
          onConfirm={() => endId && destroyMut.mutate(endId)}
          confirmLabel={t('safeBrowser.endConfirm')}
          confirmDisabled={destroyMut.isPending}
        />
      ) : null}
    </StandardPage>
  )
}