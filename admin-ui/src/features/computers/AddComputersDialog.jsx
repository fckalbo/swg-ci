import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CopyIcon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { RadioCard } from '@/components/ksar/RadioCard.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import DownloadAgentButton from './DownloadAgentButton.jsx'
import LinuxAgentNote from './LinuxAgentNote.jsx'
import { useApplianceUrls } from './hooks/useApplianceUrls.js'
import { buildEnrolCommand } from './lib/enrollUrls.js'
import { enrollWaitlistState } from './lib/enrollWaitlist.js'
import { parseUtilization } from './lib/utilization.js'

/**
 * P03 choose mode → P04 code ready (single-use or rollout).
 * @param {{ open: boolean, onClose: () => void }} props
 */
export default function AddComputersDialog({ open, onClose }) {
  const { t } = useTranslation('computers')
  const toast = useToast()
  const qc = useQueryClient()
  const { enrolmentUrl } = useApplianceUrls()
  const [mode, setMode] = useState('single')
  const [rollout, setRollout] = useState({ pcs: 100, days: 7 })
  const [code, setCode] = useState(null)
  const [step, setStep] = useState('choose')
  /** Live device_ids at code issue time; null until snapshotted on the code step */
  const [baselineIds, setBaselineIds] = useState(null)

  useEffect(() => {
    if (!open) {
      setStep('choose')
      setCode(null)
      setMode('single')
      setBaselineIds(null)
    }
  }, [open])

  const liveQ = useQuery({
    queryKey: ['admin-endpoints', 'live', 'add-dialog'],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints', { params: { status: 'live' } })
      return data
    },
    enabled: open,
    refetchInterval: open && step === 'code' && Boolean(code) ? 10_000 : false,
  })

  const codesQ = useQuery({
    queryKey: ['admin-enrollment-codes'],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints/enrollment-codes')
      return data
    },
    enabled: open,
  })

  useEffect(() => {
    if (step !== 'code' || !code || baselineIds !== null) return
    if (!liveQ.isFetched) return
    const ids = new Set((liveQ.data?.items ?? []).map((row) => row.device_id).filter(Boolean))
    setBaselineIds(ids)
  }, [step, code, baselineIds, liveQ.isFetched, liveQ.data])

  const util = useMemo(() => parseUtilization(liveQ.data), [liveQ.data])

  const seatsWarning = useMemo(() => {
    if (mode !== 'rollout' || !util.available) return false
    const requested = Number(rollout.pcs) || 1
    return util.active + requested > util.max
  }, [mode, rollout.pcs, util])

  const createMut = useMutation({
    mutationFn: async (kind) => {
      const body =
        kind === 'rollout'
          ? {
              ttl_minutes: Math.min(14, Math.max(1, Number(rollout.days) || 7)) * 24 * 60,
              max_uses: Math.min(1000, Math.max(1, Number(rollout.pcs) || 100)),
            }
          : { ttl_minutes: 30, max_uses: 1 }
      const { data } = await api.post('/admin/endpoints/enrollment-codes', body)
      return { ...data, kind }
    },
    onSuccess: (data) => {
      setBaselineIds(null)
      setCode(data)
      setStep('code')
      qc.invalidateQueries({ queryKey: ['admin-endpoints'] })
      qc.invalidateQueries({ queryKey: ['admin-enrollment-codes'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const copyCode = () => {
    if (code?.code) {
      void navigator.clipboard?.writeText(code.code)
      toast(t('enroll.copied'))
    }
  }

  const cancelMut = useMutation({
    mutationFn: async (codeId) => {
      const { data } = await api.delete(`/admin/endpoints/enrollment-codes/${encodeURIComponent(codeId)}`)
      return data
    },
    onSuccess: () => {
      toast(t('enroll.cancelled', 'Enrolment code cancelled'))
      setCode(null)
      setStep('choose')
      setBaselineIds(null)
      qc.invalidateQueries({ queryKey: ['admin-endpoints'] })
      qc.invalidateQueries({ queryKey: ['admin-enrollment-codes'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const activeCodes = useMemo(
    () => (codesQ.data?.items ?? []).filter((row) => row.state === 'active'),
    [codesQ.data],
  )

  const timeLeftLabel = (expiresAt) => {
    const ms = Date.parse(String(expiresAt || ''))
    if (Number.isNaN(ms)) return '—'
    const left = ms - Date.now()
    if (left <= 0) return t('codesList.state.expired')
    const mins = Math.round(left / 60000)
    if (mins < 90) return t('codesList.timeLeftMinutes', { count: mins })
    const hours = Math.round(mins / 60)
    if (hours < 48) return t('codesList.timeLeftHours', { count: hours })
    return t('codesList.timeLeftDays', { count: Math.round(hours / 24) })
  }

  const enrolCommand = buildEnrolCommand(code?.code, enrolmentUrl)
  const dataAddress = enrolmentUrl ? enrolmentUrl.replace(/^http:\/\//, '').replace(/:\d+$/, '') : ''
  const copyCommand = () => {
    if (enrolCommand) {
      void navigator.clipboard?.writeText(enrolCommand)
      toast(t('enroll.commandCopied'))
    }
  }

  if (step === 'choose') {
    return (
      <Dialog
        open={open}
        title={t('enroll.chooseTitle')}
        description={t('enroll.chooseSubtitle')}
        onClose={onClose}
        confirmLabel={t('enroll.generate')}
        onConfirm={() => createMut.mutate(mode)}
        confirmDisabled={createMut.isPending}
      >
        {seatsWarning ? (
          <Notice tone="warning" className="mb-4" title={t('enroll.seatsWarningTitle')}>
            {t('enroll.seatsWarningBody', { active: util.available ? util.active : 0, max: util.available ? util.max : 0 })}
          </Notice>
        ) : null}
        <RadioCard
          label={t('enroll.howMany')}
          name="enroll-mode"
          value={mode}
          onChange={setMode}
          options={[
            { value: 'single', title: t('enroll.onePcTitle'), description: t('enroll.onePcDesc') },
            { value: 'rollout', title: t('enroll.manyTitle'), description: t('enroll.manyDesc') },
          ]}
        />
        {mode === 'rollout' ? (
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <Field
              label={t('enroll.rolloutPcs')}
              type="number"
              min={1}
              max={1000}
              value={rollout.pcs}
              onChange={(e) => setRollout((r) => ({ ...r, pcs: e.target.value }))}
            />
            <Field
              label={t('enroll.rolloutDays')}
              type="number"
              min={1}
              max={14}
              value={rollout.days}
              onChange={(e) => setRollout((r) => ({ ...r, days: e.target.value }))}
            />
          </div>
        ) : null}
        <CodesList
          items={activeCodes}
          t={t}
          timeLeftLabel={timeLeftLabel}
          onCancel={(codeId) => cancelMut.mutate(codeId)}
          cancelPending={cancelMut.isPending}
        />
      </Dialog>
    )
  }

  return (
    <Dialog
      open={open}
      title={t('enroll.codeTitle')}
      onClose={onClose}
      onConfirm={onClose}
      confirmLabel={t('enroll.done')}
    >
      <Notice tone="info" title={t('enroll.showOnceTitle')} className="mb-4">
        {t('enroll.showOnceBody')}
      </Notice>
      <div className="flex items-center gap-2">
        <MonoText className="flex-1 rounded-md border border-seam bg-panel-sunk px-3 py-2 text-lg">{code?.code}</MonoText>
        <Button type="button" variant="secondary" onClick={copyCode} aria-label={t('enroll.copy')}>
          <CopyIcon className="size-4" />
        </Button>
      </div>
      {!enrolmentUrl ? (
        <Notice tone="warning" className="mt-3" title={t('enroll.serverMissingTitle')}>
          <p>{t('enroll.serverMissingBody')}</p>
          <p className="mt-1 text-xs text-ink-slate">{t('enroll.serverMissingHelp')}</p>
        </Notice>
      ) : null}
      <h3 className="mt-4 text-sm font-semibold text-ink">{t('enroll.onEachPc')}</h3>
      <ol className="mt-2 list-decimal space-y-3 ps-5 text-sm text-ink-slate">
        <li>
          <p className="font-medium text-ink">{t('enroll.stepInstallTitle')}</p>
          <p>{t('enroll.stepInstallBody')}</p>
        </li>
        <li>
          <p className="font-medium text-ink">{t('enroll.stepEnrollTitle')}</p>
          {enrolCommand ? (
            <>
              <div className="mt-1 flex items-center gap-2">
                <div className="min-w-0 flex-1 rounded-md border border-seam bg-panel-sunk px-3 py-2">
                  {/* Wraps at spaces only, so the program, the code and the URL each stay whole. */}
                  <MonoText className="break-words text-xs text-ink">{enrolCommand}</MonoText>
                </div>
                <Button type="button" variant="secondary" onClick={copyCommand} aria-label={t('enroll.copyCommand')}>
                  <CopyIcon className="size-4" />
                </Button>
              </div>
              <p className="mt-1">{t('enroll.stepEnrollBody', { address: dataAddress })}</p>
            </>
          ) : (
            <p>{t('enroll.stepEnrollNoAddress')}</p>
          )}
        </li>
        <li>
          <p className="font-medium text-ink">{t('enroll.stepSignInTitle')}</p>
          <p>{t('enroll.stepSignInBody')}</p>
        </li>
      </ol>
      <Waitlist liveItems={liveQ.data?.items} baselineIds={baselineIds} t={t} />
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <DownloadAgentButton />
        <LinuxAgentNote />
        {code?.code_id ? (
          <Button
            type="button"
            variant="danger-outline"
            disabled={cancelMut.isPending}
            onClick={() => cancelMut.mutate(code.code_id)}
          >
            {t('enroll.cancelCode', 'Cancel this code')}
          </Button>
        ) : null}
      </div>
    </Dialog>
  )
}

/**
 * @param {{
 *   items: Array<{ code_id: string, uses: number, max_uses: number, expires_at?: string, state?: string }>,
 *   t: (k: string, o?: object) => string,
 *   timeLeftLabel: (expiresAt: string | undefined) => string,
 *   onCancel: (codeId: string) => void,
 *   cancelPending: boolean,
 * }} props
 */
export function CodesList({ items, t, timeLeftLabel, onCancel, cancelPending }) {
  return (
    <div className="mt-5 border-t border-seam pt-4">
      <h3 className="text-sm font-semibold text-ink">{t('codesList.title')}</h3>
      {items.length === 0 ? (
        <p className="mt-2 text-sm text-ink-slate">{t('codesList.empty')}</p>
      ) : (
        <ul className="mt-2 space-y-2">
          {items.map((row) => (
            <li
              key={row.code_id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-seam bg-panel-sunk px-3 py-2 text-sm"
            >
              <div className="min-w-0">
                <MonoText className="text-xs text-ink-slate">{row.code_id}</MonoText>
                <p className="text-ink">
                  {t('codesList.uses', { used: row.uses, max: row.max_uses })}
                  {' · '}
                  {t('codesList.timeLeft')}: {timeLeftLabel(row.expires_at)}
                </p>
              </div>
              <Button
                type="button"
                variant="danger-outline"
                disabled={cancelPending}
                onClick={() => onCancel(row.code_id)}
              >
                {t('codesList.cancel')}
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/**
 * @param {{
 *   liveItems: unknown[] | undefined,
 *   baselineIds: Set<string> | null,
 *   t: (k: string, o?: object) => string,
 * }} props
 */
export function Waitlist({ liveItems, baselineIds, t }) {
  const { waiting, newCount } = enrollWaitlistState(liveItems, baselineIds)
  if (!waiting) {
    return (
      <div className="mt-4 rounded-lg border border-seam">
        <State kind="empty" title={t('enroll.firstSeenTitle')}>
          {t('enroll.firstSeenBody', { count: newCount })}
        </State>
      </div>
    )
  }
  return (
    <div className="mt-4 rounded-lg border border-seam">
      <State kind="empty" title={t('enroll.waitingTitle')}>
        {t('enroll.waitingBody')}
      </State>
    </div>
  )
}
