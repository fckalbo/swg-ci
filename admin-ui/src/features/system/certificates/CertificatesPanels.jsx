import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { DownloadIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { certExpiryChipTone, certExpiryTone } from '../lib/certExpiry.js'
import { isCertSwitchBlocked } from '../lib/certTrust.js'
import { downloadCaPem, splitSans } from './useCertificatesApi.js'

const STEPS = ['create', 'distribute', 'switch', 'retire']

/**
 * @param {{
 *   statusQ: import('@tanstack/react-query').UseQueryResult,
 *   trustQ: import('@tanstack/react-query').UseQueryResult,
 *   rotateLeaf: import('@tanstack/react-query').UseMutationResult,
 *   startCa: import('@tanstack/react-query').UseMutationResult,
 *   confirmCa: import('@tanstack/react-query').UseMutationResult,
 *   abortCa: import('@tanstack/react-query').UseMutationResult,
 *   onToast: (msg: string) => void,
 * }} props
 */
export default function CertificatesPanels({ statusQ, trustQ, rotateLeaf, startCa, confirmCa, abortCa, onToast }) {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const s = statusQ.data || {}
  const leaf = s.leaf || {}
  const ca = s.ca || {}
  const interception = s.interception_ca || null
  const endpoints = trustQ.data?.endpoints || {}
  const caRotation = s.ca_rotation || {}
  const pendingCa = caRotation?.status === 'pending_confirm'
  const stagedCn = String(caRotation?.subject_cn || caRotation?.params?.common_name || '').trim()

  let interceptionLine = ''
  if (interception?.state === 'legacy_shared') {
    // Exact operator message (EN source); FR/AR translate the same sentence.
    interceptionLine = t('certificates.interceptionLegacy', {
      defaultValue:
        'Interception CA shared with appliance CA (legacy) — split through the CA transition',
    })
  } else if (interception?.state === 'split') {
    interceptionLine = t('certificates.interceptionSplit', {
      defaultValue: 'Interception CA is separate from the appliance CA ({{cn}}). Ends on {{when}}.',
      cn: interception.subject_cn || '—',
      when: interception.not_after || '—',
    })
  } else if (interception?.state === 'missing') {
    interceptionLine = t('certificates.interceptionMissing', {
      defaultValue: 'No interception CA on this appliance.',
    })
  } else if (interception?.message) {
    interceptionLine = String(interception.message)
  }
  const stale = Number(endpoints.stale ?? 0)
  const unknown = Number(endpoints.unknown ?? 0)
  const current = Number(endpoints.current ?? 0)
  const total = current + stale + unknown
  const switchBlocked = isCertSwitchBlocked(endpoints)
  // W2-PF11: during a staged rotation, enrolled PCs that have not yet received the new CA (their
  // agent reports what it trusts); they would need re-enrolment after the switch.
  const rotation = trustQ.data?.rotation || null
  const notAcked = Number(rotation?.not_acknowledged ?? 0)
  const notTold = Number(rotation?.unknown ?? 0)
  const agentsNote = rotation
    ? [
        notAcked > 0 ? t('certificates.confirmDialogAgentsMissing', { count: notAcked }) : '',
        notAcked === 0 && notTold === 0 ? t('certificates.confirmDialogAgentsAll') : '',
        notTold > 0 ? t('certificates.confirmDialogAgentsUnknown', { count: notTold }) : '',
      ]
        .filter(Boolean)
        .join(' ')
    : ''

  const leafTone = certExpiryTone(leaf.days_left, {
    lifetimeDays: leaf.lifetime_days,
    autoRenewed: leaf.auto_renewed !== false,
  })
  const leafChip = certExpiryChipTone(leafTone)

  const [form, setForm] = useState({
    common_name: '',
    organization: '',
    organizational_unit: '',
    country: '',
    validity_years: 10,
    key_size: 2048,
  })
  const [leafForm, setLeafForm] = useState({ sans: '', validity_days: 90 })
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [clientError, setClientError] = useState('')
  const [downloadError, setDownloadError] = useState('')

  function activeStep() {
    if (!pendingCa && !caRotation?.status) return 0
    if (pendingCa) return 2
    if (caRotation?.status === 'pending_confirm') return 2
    return 1
  }
  const stepIndex = activeStep()

  async function onDownload(staged) {
    setDownloadError('')
    try {
      await downloadCaPem({ staged })
      onToast(t('certificates.downloadStarted'))
    } catch (e) {
      setDownloadError(formatApiError(e))
    }
  }

  function onStage(e) {
    e.preventDefault()
    setClientError('')
    const cn = String(form.common_name || '').trim()
    if (!cn) {
      setClientError(t('certificates.cnRequired'))
      return
    }
    startCa.mutate(
      {
        common_name: cn,
        validity_years: Number(form.validity_years) || 10,
        key_size: Number(form.key_size) || 2048,
        organization: form.organization?.trim() || undefined,
        organizational_unit: form.organizational_unit?.trim() || undefined,
        country: form.country?.trim().toUpperCase() || undefined,
      },
      {
        onSuccess: () => onToast(t('certificates.stageStarted')),
        onError: (err) => onToast(t('certificates.saveFailed', { detail: formatApiError(err) })),
      },
    )
  }

  function onRotateLeaf(e) {
    e.preventDefault()
    // W10 A33 (B-123): the server knows dns_sans / ip_sans only and refuses any other field.
    const { dns_sans, ip_sans } = splitSans(leafForm.sans)
    rotateLeaf.mutate(
      { dns_sans, ip_sans, validity_days: Number(leafForm.validity_days) || 90 },
      {
        onSuccess: () => onToast(t('certificates.leafRotateStarted')),
        onError: (err) => onToast(t('certificates.saveFailed', { detail: formatApiError(err) })),
      },
    )
  }

  if (statusQ.isPending || trustQ.isPending) return <State kind="skeleton" />

  return (
    <div className="flex flex-col gap-5">
      <section className="grid gap-4 md:grid-cols-2">
        <div className="rounded-lg border border-seam bg-panel p-4">
          <h2 className="font-heading text-base font-semibold text-ink">{t('certificates.gatewayTitle')}</h2>
          <p className="mt-1 text-sm text-ink-slate">{t('certificates.gatewayHint')}</p>
          <div className="mt-3 flex items-center gap-2">
            <Chip tone={leafChip}>
              {leafTone === 'critical'
                ? t('certificates.expiryCritical', { days: leaf.days_left ?? '—' })
                : leafTone === 'rotate'
                  ? t('certificates.expiryRotate', { days: leaf.days_left ?? '—' })
                  : leafTone === 'warn'
                    ? t('certificates.expiryWarn', { days: leaf.days_left ?? '—' })
                    : t('certificates.expiryOk')}
            </Chip>
          </div>
          {leaf.not_after ? (
            <p className="mt-2 text-sm text-ink" data-testid="leaf-not-after">
              {t('certificates.endsOn', { defaultValue: 'Ends on {{when}}', when: leaf.not_after })}
            </p>
          ) : null}
          {leaf.renewal_failed || leaf.renewal_failure_reason ? (
            <p className="mt-2 text-sm text-ink-slate">{t('certificates.renewalReasonNotAvailable')}</p>
          ) : null}
          <MonoText className="mt-2 text-xs">{leaf.fingerprint_sha256 || t('common.emptyValue')}</MonoText>
        </div>
        <div className="rounded-lg border border-seam bg-panel p-4">
          <h2 className="font-heading text-base font-semibold text-ink">{t('certificates.companyRootTitle')}</h2>
          <p className="mt-1 text-sm text-ink-slate">{t('certificates.companyRootHint')}</p>
          {ca.not_after ? (
            <p className="mt-2 text-sm text-ink" data-testid="ca-not-after">
              {t('certificates.endsOn', { defaultValue: 'Ends on {{when}}', when: ca.not_after })}
            </p>
          ) : null}
          {interceptionLine ? (
            <p className="mt-2 text-sm text-ink" data-testid="interception-ca-status">
              {interceptionLine}
            </p>
          ) : null}
          <p className="mt-2 text-sm">
            {t('certificates.trustCounts', { current, stale, unknown, total })}
          </p>
          <Notice tone="info">{t('certificates.pcListNotAvailable')}</Notice>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => onDownload(false)}>
              <DownloadIcon className="size-3.5" aria-hidden />
              {t('certificates.downloadRoot')}
            </Button>
            <Link to="/computers" className="text-sm font-medium text-petrol underline">
              {t('certificates.openComputers')}
            </Link>
          </div>
          {downloadError ? (
            <Notice tone="warning" title={t('certificates.downloadError')}>
              {downloadError}
            </Notice>
          ) : null}
        </div>
      </section>

      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="font-heading text-base font-semibold text-ink">{t('certificates.replaceRootTitle')}</h2>
        <p className="mt-1 text-sm text-ink-slate">{t('certificates.replaceRootHint')}</p>
        <ol className="mt-3 flex flex-col gap-2">
          {STEPS.map((step, i) => (
            <li key={step} className={`rounded-md border border-seam px-3 py-2 text-sm ${i <= stepIndex ? 'bg-petrol-wash/30' : ''}`}>
              <span className="font-medium">{t(`certificates.steps.${step}`)}</span>
              {step === 'distribute' && pendingCa ? (
                <span className="ms-2 text-ink-slate">
                  {t('certificates.progress', { current, total })}
                </span>
              ) : null}
            </li>
          ))}
        </ol>
        <form className="mt-4 grid gap-3 sm:grid-cols-2" onSubmit={onStage}>
          <Field
            id="ca-cn"
            label={t('certificates.cnLabel')}
            value={form.common_name}
            onChange={(e) => setForm((f) => ({ ...f, common_name: e.target.value }))}
          />
          <Field
            id="ca-years"
            label={t('certificates.yearsLabel')}
            type="number"
            value={String(form.validity_years)}
            onChange={(e) => setForm((f) => ({ ...f, validity_years: e.target.value }))}
          />
          <div className="flex flex-wrap gap-2 sm:col-span-2">
            {/* W10 A9 (B-124): stage, switch and discard are superadmin only (the server answers 403). */}
            {isSuperadmin ? (
              <Button type="submit" variant="secondary" disabled={startCa.isPending}>
                {t('certificates.stageRoot')}
              </Button>
            ) : (
              <span className="self-center text-xs font-medium text-ink-slate" data-testid="ca-superadmin-only">
                {t('settingsHub.whoSuperadmin')}
              </span>
            )}
            {pendingCa ? (
              <Button type="button" variant="secondary" onClick={() => onDownload(true)}>
                {t('certificates.downloadStaged')}
              </Button>
            ) : null}
            {isSuperadmin ? (
              <>
                <Button
                  type="button"
                  variant="primary"
                  disabled={!pendingCa || switchBlocked || confirmCa.isPending}
                  title={switchBlocked ? t('certificates.switchBlockedWhy', { stale, unknown }) : undefined}
                  onClick={() => setConfirmOpen(true)}
                >
                  {t('certificates.confirmSwitch')}
                </Button>
                <Button type="button" variant="ghost" disabled={!pendingCa} onClick={() => abortCa.mutate()}>
                  {t('certificates.abortStage')}
                </Button>
              </>
            ) : null}
          </div>
        </form>
        {clientError || startCa.isError ? (
          <Notice tone="warning" title={t('certificates.saveFailedTitle')}>
            {clientError || formatApiError(startCa.error)}
          </Notice>
        ) : null}
      </section>

      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="font-heading text-base font-semibold text-ink">{t('certificates.renewGatewayTitle')}</h2>
        <form className="mt-3 grid gap-3 sm:grid-cols-2" onSubmit={onRotateLeaf}>
          <Field
            id="leaf-sans"
            label={t('certificates.sansLabel')}
            value={leafForm.sans}
            onChange={(e) => setLeafForm((f) => ({ ...f, sans: e.target.value }))}
          />
          <Field
            id="leaf-days"
            label={t('certificates.daysLabel')}
            type="number"
            value={String(leafForm.validity_days)}
            onChange={(e) => setLeafForm((f) => ({ ...f, validity_days: e.target.value }))}
          />
          <Button type="submit" variant="secondary" disabled={rotateLeaf.isPending}>
            {t('certificates.rotateGateway')}
          </Button>
        </form>
      </section>

      <Dialog
        open={confirmOpen}
        danger
        title={t('certificates.confirmDialogTitle')}
        description={[agentsNote, t('certificates.confirmDialogBody', { cn: stagedCn })].filter(Boolean).join(' ')}
        confirmText={stagedCn}
        confirmLabel={t('certificates.confirmSwitch')}
        confirmDisabled={!stagedCn || confirmCa.isPending}
        onClose={() => setConfirmOpen(false)}
        onConfirm={() =>
          confirmCa.mutate(undefined, {
            onSuccess: () => {
              setConfirmOpen(false)
              onToast(t('certificates.switchDone'))
            },
            onError: (err) => onToast(t('certificates.saveFailed', { detail: formatApiError(err) })),
          })
        }
      />
    </div>
  )
}
