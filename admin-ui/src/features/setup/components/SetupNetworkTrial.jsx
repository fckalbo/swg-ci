import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CheckIcon, CircleAlertIcon, Loader2Icon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import {
  buildNetworkTrialChecks,
  networkTrialReachabilitySupported,
} from '@/features/setup/lib/networkTrialChecks.js'
import {
  clearWizardTrialPending,
  isWizardTrialPending,
  markWizardTrialPending,
} from '@/features/setup/lib/trialSession.js'
import { trialSecondsRemaining } from '@/features/network/lib/networkDesired.js'
import {
  getNetworkDesired,
  getNetworkIsolation,
  getNetworkStatus,
  postNetworkConfirm,
  postNetworkRollback,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * S05 — netplan try countdown; People only after confirm.
 * @param {{
 *   onConfirmed?: () => void,
 *   onStayOnNetwork?: () => void,
 *   onTrialRolledBack?: () => void,
 * }} props
 */
export function SetupNetworkTrial({ onConfirmed, onStayOnNetwork, onTrialRolledBack }) {
  const { t } = useTranslation('setup')
  const qc = useQueryClient()
  const statusQ = useQuery({
    queryKey: ['admin', 'network', 'status'],
    queryFn: getNetworkStatus,
    refetchInterval: (q) => (q.state.data?.trial_active ? 2000 : 4000),
  })
  const desiredQ = useQuery({ queryKey: ['admin', 'network', 'desired'], queryFn: getNetworkDesired })
  const isolationQ = useQuery({ queryKey: ['admin', 'network', 'isolation'], queryFn: getNetworkIsolation, retry: false })

  const status = statusQ.data
  const trialActive = Boolean(status?.trial_active)
  const [countdown, setCountdown] = useState(null)
  const wasTrialRef = useRef(trialActive)

  useEffect(() => {
    if (trialActive) wasTrialRef.current = true
  }, [trialActive])

  useEffect(() => {
    if (!trialActive || !status) {
      setCountdown(null)
      return
    }
    markWizardTrialPending()
    const tick = () => setCountdown(trialSecondsRemaining(status))
    tick()
    const id = setInterval(tick, 1000)
    return () => clearInterval(id)
  }, [trialActive, status])

  useEffect(() => {
    const pending = isWizardTrialPending()
    if (!pending || trialActive || !wasTrialRef.current) return
    clearWizardTrialPending()
    onTrialRolledBack?.()
    onStayOnNetwork?.()
  }, [trialActive, onStayOnNetwork, onTrialRolledBack])

  const confirmMut = useMutation({
    mutationFn: () => postNetworkConfirm(),
    onSuccess: async () => {
      clearWizardTrialPending()
      await qc.invalidateQueries({ queryKey: ['admin', 'network'] })
      await qc.refetchQueries({ queryKey: ['admin', 'network', 'status'] })
      const latest = qc.getQueryData(['admin', 'network', 'status'])
      if (latest?.trial_active) return
      onConfirmed?.()
    },
  })

  const rollbackMut = useMutation({
    mutationFn: () => postNetworkRollback(),
    onSuccess: () => {
      clearWizardTrialPending()
      qc.invalidateQueries({ queryKey: ['admin', 'network'] })
      onTrialRolledBack?.()
      onStayOnNetwork?.()
    },
  })

  if (statusQ.isError) {
    return (
      <Notice tone="warning" title={t('trial.statusErrorTitle')}>
        {formatApiError(statusQ.error)}
      </Notice>
    )
  }

  if (!statusQ.data && statusQ.isPending) {
    return (
      <div className="text-ink-slate flex items-center gap-2 text-sm" role="status">
        <Loader2Icon className="size-4 animate-spin" aria-hidden />
        {t('trial.loading')}
      </div>
    )
  }

  if (!trialActive) {
    return (
      <Notice tone="info" title={t('trial.inactiveTitle')}>
        {t('trial.inactiveBody')}
      </Notice>
    )
  }

  const checks = buildNetworkTrialChecks({
    status,
    desired: desiredQ.data,
    isolation: isolationQ.data,
    statusFetchedAtMs: statusQ.dataUpdatedAt,
  })

  const mins = countdown != null ? Math.floor(countdown / 60) : null
  const secs = countdown != null ? countdown % 60 : null
  const countdownLabel =
    countdown == null
      ? '—'
      : t('trial.countdown', { minutes: mins, seconds: String(secs).padStart(2, '0') })

  const apiGap = !networkTrialReachabilitySupported(status)

  return (
    <div className="flex flex-col gap-5">
      <div className="border border-seam rounded-lg bg-panel p-5">
        <p className="text-3xl font-semibold tabular-nums">{countdownLabel}</p>
        <p className="text-ink-slate mt-2 text-sm">{t('trial.countdownHint')}</p>
      </div>

      {apiGap ? (
        <Notice tone="warning" title={t('trial.checksGapTitle')}>
          {t('trial.checksGapBody')}
        </Notice>
      ) : null}

      <ul className="border border-seam divide-y divide-seam rounded-lg bg-panel">
        {checks.map((row) => (
          <li key={row.id} className="flex items-center justify-between gap-3 px-4 py-3 text-sm">
            <span>{t(`trial.check.${row.id}`)}</span>
            <span className="flex items-center gap-2 font-mono text-xs">
              {row.target ? <span className="text-ink-slate">{row.target}</span> : null}
              <StatusIcon state={row.state} t={t} />
            </span>
          </li>
        ))}
      </ul>

      {(confirmMut.isError || rollbackMut.isError) && (
        <Notice tone="warning" title={t('trial.actionFailed')}>
          {formatApiError(confirmMut.error || rollbackMut.error)}
        </Notice>
      )}

      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="secondary" disabled={rollbackMut.isPending} onClick={() => rollbackMut.mutate()}>
          {t('trial.cancelNow')}
        </Button>
        <Button type="button" variant="primary" disabled={confirmMut.isPending} onClick={() => confirmMut.mutate()}>
          {t('trial.keepSettings')}
        </Button>
      </div>
    </div>
  )
}

/** @param {{ state?: string, t: (k: string) => string }} props */
function StatusIcon({ state, t }) {
  if (state === 'pass') return <CheckIcon className="text-allow size-4" aria-label={t('trial.status.pass')} />
  if (state === 'fail') return <CircleAlertIcon className="text-block size-4" aria-label={t('trial.status.fail')} />
  return <span className="text-ink-slate text-xs" aria-label={t('trial.status.pending')}>—</span>
}
