import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { State } from '@/components/ksar/State.jsx'
import { getEffectiveConfig, getOwnMonitoring, setOwnMonitoring } from '@/shared/lib/adminApi.js'
import { EFFECTIVE_CONFIG_KEY } from './useOwnMonitoringConsole.js'
import { consoleView, listNames, refusalKind, switchView } from './ownMonitoringView.js'

export const OWN_MONITORING_KEY = ['admin', 'monitoring', 'own']

const STATE_TONE = { off: 'neutral', applied: 'allow', not_applied: 'block', not_verified: 'safe', nothing_here: 'neutral' }
const VIEW_TONE = { running: 'allow', off_by_choice: 'neutral', down: 'block', not_answering: 'safe', not_verified: 'neutral' }
const ERROR_KEY = { conflict: 'conflict', not_applied: 'notApplied', not_allowed: 'notAllowed', unknown: 'unknown' }
const linkClass = 'text-sm font-medium text-petrol underline'

/**
 * W9-6 part B (design §8): "Use my monitoring". GET/PUT /admin/monitoring/own are require_role("superadmin")
 * with an interactive session (sidecar own_monitoring.py, get_own_monitoring / put_own_monitoring), so only a
 * super admin reads or changes it; any other role gets a sentence, no call and no button.
 * - It lists the services the answer names in `stops`, says Prometheus and alerts stay on, and who changed
 *   the switch and when. Where `stops` is empty: "nothing to switch off on this edition".
 * - `applied`, `still_running` and (backend round 3, CTO RULING W9-6 Q-APPLIED) `not_answering` are shown as
 *   returned. A not-answering service is never shown as off or as applied.
 * - While the switch is on, it shows what the console sees (GET /admin/effective-config modules.obs_full):
 *   the view per service and how long ago it was checked. Not answering or not checked yet is never "off".
 * - It asks before switching and names what stops (or starts). A 409 (the module list names obs_full) and a
 *   503 (nothing changed) are said in the console's words, never the server's.
 */
export default function OwnMonitoringPanel() {
  const { t, i18n } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: OWN_MONITORING_KEY, queryFn: () => getOwnMonitoring(), enabled: Boolean(isSuperadmin), retry: false })
  const view = q.isSuccess ? switchView(q.data) : null
  const showConsole = Boolean(isSuperadmin && view?.on && view.kind !== 'nothing_here')
  const effQ = useQuery({ queryKey: EFFECTIVE_CONFIG_KEY, queryFn: () => getEffectiveConfig(), enabled: showConsole, retry: false })
  const [asking, setAsking] = useState(/** @type {boolean | null} */ (null))
  const [errorKind, setErrorKind] = useState(/** @type {string | null} */ (null))

  const mut = useMutation({
    mutationFn: (on) => setOwnMonitoring(on),
    onSuccess: (data) => {
      setAsking(null)
      setErrorKind(null)
      qc.setQueryData(OWN_MONITORING_KEY, data)
      // The menu, Health links and Logs read GET /admin/edition; the console view reads effective-config.
      qc.invalidateQueries({ queryKey: ['admin', 'edition'] })
      qc.invalidateQueries({ queryKey: EFFECTIVE_CONFIG_KEY })
    },
    onError: (err) => {
      setAsking(null)
      setErrorKind(refusalKind(err))
      qc.invalidateQueries({ queryKey: OWN_MONITORING_KEY })
    },
  })

  const plain = (id) => t(`ownMonitoring.service.${id}`, { defaultValue: id })
  const list = (ids) => listNames(ids.map(plain), i18n.language)
  const checkAgain = (
    <Button type="button" variant="secondary" disabled={q.isFetching} onClick={() => q.refetch()}>
      {t('ownMonitoring.checkAgain')}
    </Button>
  )

  let body
  if (!isSuperadmin) {
    body = (
      <p data-own-state="super_only" className="text-ink-slate">
        {t('ownMonitoring.superOnly')}
      </p>
    )
  } else if (q.isPending) {
    body = <State kind="skeleton" />
  } else if (!view) {
    const kind = q.isError ? refusalKind(q.error) : 'unknown'
    body = (
      <div data-own-state="unreadable" className="space-y-2">
        <p className="text-ink">{t(kind === 'not_allowed' ? 'ownMonitoring.error.notAllowed' : 'ownMonitoring.error.readFailed')}</p>
        {checkAgain}
      </div>
    )
  } else {
    const { kind, stops, stillRunning, notAnswering } = view
    const runsSet = kind !== 'nothing_here'
    // A service named in not_answering is never shown as applied.
    const applied = notAnswering?.length ? false : view.applied
    const cv = showConsole && effQ.isSuccess ? consoleView(effQ.data) : null
    body = (
      <>
        <div data-own-status data-own-state={kind} className="space-y-1 rounded-md border border-seam px-3 py-2">
          <p className="flex flex-wrap items-center gap-2">
            <span className="text-ink-slate">{t('ownMonitoring.statusLabel')}</span>
            <Chip tone={STATE_TONE[kind]}>{t(`ownMonitoring.state.${kind}`)}</Chip>
          </p>
          {kind === 'nothing_here' ? <p>{t(view.on ? 'ownMonitoring.switchIsOn' : 'ownMonitoring.switchIsOff')}</p> : null}
          <p className="text-ink">{t(`ownMonitoring.meaning.${kind}`)}</p>
          {stillRunning.length ? <p className="text-ink">{t('ownMonitoring.stillRunning', { service: list(stillRunning) })}</p> : null}
          {notAnswering?.length ? (
            <>
              <p className="text-ink">{t('ownMonitoring.notAnswering', { service: list(notAnswering) })}</p>
              <p className="text-xs text-ink-slate">{t('ownMonitoring.notAnsweringHelp')}</p>
            </>
          ) : null}
          <p className="text-ink-slate">{t(`ownMonitoring.todo.${kind}`)}</p>
          {kind === 'not_applied' || kind === 'not_verified' ? (
            <div className="flex flex-wrap items-center gap-3 pt-1">
              {checkAgain}
              <Link className={linkClass} to="/health">
                {t('ownMonitoring.openHealth')}
              </Link>
            </div>
          ) : null}
        </div>

        <p data-own-changed className="text-ink-slate">
          {view.updatedBy
            ? view.updatedAt
              ? t('ownMonitoring.changedBy', { who: view.updatedBy, when: view.updatedAt.toLocaleString() })
              : t('ownMonitoring.changedByWho', { who: view.updatedBy })
            : t('ownMonitoring.neverChanged')}
        </p>

        {runsSet && view.on ? (
          <dl className="grid gap-2 sm:grid-cols-3">
            <div data-own-applied>
              <dt className="text-ink-slate">{t('ownMonitoring.appliedLabel')}</dt>
              <dd className="text-ink">
                {applied === true
                  ? t('ownMonitoring.appliedYes')
                  : applied === false
                    ? t('ownMonitoring.appliedNo')
                    : t('ownMonitoring.appliedUnknown')}
              </dd>
            </div>
            <div data-own-still-running>
              <dt className="text-ink-slate">{t('ownMonitoring.stillRunningLabel')}</dt>
              <dd className="text-ink">{stillRunning.length ? list(stillRunning) : t('ownMonitoring.none')}</dd>
            </div>
            {notAnswering?.length ? (
              <div data-own-not-answering>
                <dt className="text-ink-slate">{t('ownMonitoring.notAnsweringLabel')}</dt>
                <dd className="text-ink">{list(notAnswering)}</dd>
              </div>
            ) : null}
          </dl>
        ) : null}

        <div className="space-y-1">
          <h3 className="font-medium text-ink">{t('ownMonitoring.stopsTitle')}</h3>
          {stops.length ? (
            <ul data-own-stops className="list-disc space-y-0.5 ps-5">
              {stops.map((id) => (
                <li key={id} data-service={id}>
                  <span className="text-ink">{plain(id)}</span> <MonoText className="text-xs">{id}</MonoText>
                </li>
              ))}
            </ul>
          ) : (
            <p data-own-stops className="text-ink-slate">
              {t('ownMonitoring.stopsEmpty')}
            </p>
          )}
          <p data-own-keeps className="text-ink">
            {t('ownMonitoring.keepsOn')}
          </p>
          <p className="text-xs text-ink-slate">{t('ownMonitoring.keepsHelp')}</p>
        </div>

        {showConsole ? (
          <div data-own-console data-console-state={effQ.isError ? 'unreadable' : cv?.kind || 'pending'} className="space-y-1">
            <h3 className="font-medium text-ink">{t('ownMonitoring.consoleTitle')}</h3>
            <p className="text-xs text-ink-slate">{t('ownMonitoring.consoleHint')}</p>
            {effQ.isPending ? <State kind="skeleton" /> : null}
            {effQ.isError ? <p className="text-ink">{t('ownMonitoring.console.unreadable')}</p> : null}
            {cv ? (
              <>
                <p data-console-summary className="text-ink">
                  {t(`ownMonitoring.console.${cv.kind}`)}
                </p>
                {cv.views.length ? (
                  <ul className="space-y-1">
                    {cv.views.map((v) => (
                      <li key={v.name} data-own-view={v.name} data-view={v.view} className="flex flex-wrap items-center gap-2">
                        <span className="text-ink">{plain(v.name)}</span>
                        <Chip tone={VIEW_TONE[v.view]}>{t(`ownMonitoring.view.${v.view}`)}</Chip>
                      </li>
                    ))}
                  </ul>
                ) : null}
                <p data-own-probe className="text-xs text-ink-slate">
                  {cv.probe.kind === 'age'
                    ? t('ownMonitoring.probeAge', { seconds: cv.probe.seconds })
                    : cv.probe.kind === 'stale'
                      ? t('ownMonitoring.probeStale')
                      : t('ownMonitoring.probeNever')}
                </p>
              </>
            ) : null}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="button"
            variant={view.on ? 'secondary' : 'primary'}
            disabled={mut.isPending}
            onClick={() => {
              setErrorKind(null)
              setAsking(!view.on)
            }}
          >
            {t(view.on ? 'ownMonitoring.turnOff' : 'ownMonitoring.turnOn')}
          </Button>
          {mut.isPending ? <span className="text-ink-slate">{t('ownMonitoring.working')}</span> : null}
        </div>

        {errorKind ? (
          <div data-own-error={errorKind} role="alert" className="space-y-1 rounded-md border border-seam px-3 py-2">
            <p className="text-ink">{t(`ownMonitoring.error.${ERROR_KEY[errorKind] || 'unknown'}`)}</p>
            {errorKind === 'conflict' ? <p className="text-xs text-ink-slate">{t('ownMonitoring.error.conflictHelp')}</p> : null}
            {errorKind === 'unknown' ? checkAgain : null}
          </div>
        ) : null}

        <Dialog
          open={asking !== null}
          title={t(asking ? 'ownMonitoring.askOnTitle' : 'ownMonitoring.askOffTitle')}
          description={
            runsSet
              ? t(asking ? 'ownMonitoring.askOnBody' : 'ownMonitoring.askOffBody', { services: list(stops) })
              : t(asking ? 'ownMonitoring.askOnNothing' : 'ownMonitoring.askOffNothing')
          }
          confirmLabel={t(asking ? 'ownMonitoring.confirmOn' : 'ownMonitoring.confirmOff')}
          confirmDisabled={mut.isPending}
          onClose={() => {
            if (!mut.isPending) setAsking(null)
          }}
          onConfirm={() => mut.mutate(Boolean(asking))}
        >
          <p className="text-sm text-ink">{t('ownMonitoring.keepsOn')}</p>
        </Dialog>
      </>
    )
  }

  return (
    <section data-own-monitoring className="rounded-lg border border-seam bg-panel">
      <header className="border-b border-seam px-4 py-3">
        <h2 className="font-heading text-base font-semibold text-ink">{t('ownMonitoring.panelTitle')}</h2>
      </header>
      <div className="space-y-4 p-4 text-sm">{body}</div>
    </section>
  )
}
