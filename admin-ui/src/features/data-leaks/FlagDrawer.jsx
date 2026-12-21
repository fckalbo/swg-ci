import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useEdition } from '@/app/EditionContext.jsx'
import { dlpKeepsEvidence } from '@/app/editionModules.js'
import { useMutation } from '@tanstack/react-query'
import { Drawer } from '@/components/ksar/Drawer.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { Segmented } from '@/components/ksar/Segmented.jsx'
import { State } from '@/components/ksar/State.jsx'
import { UnsavedChangesGuard } from '@/components/ksar/UnsavedChangesGuard.jsx'
import { TriggerRuleBadge } from './components/TriggerRuleBadge.jsx'
import {
  caseEvidenceState,
  caseLinkedInvestigationId,
  caseTransferHonestyNote,
} from './lib/dlpCaseDrawer.js'
import {
  flagDestination,
  flagFindingSummary,
  flagPersonPc,
  flagPrimaryLabel,
  flagReviewStatus,
  flagSensitivityClass,
  formatFlagTime,
} from './lib/flagRow.js'
import { getDlpEvent, patchDlpEventCase } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

/** What agents before the AG-03 fix sent instead of the user's reason. */
const LEGACY_AGENT_JUSTIFICATION = 'user_justified'

/**
 * @param {{
 *   row: Record<string, unknown> | null,
 *   open: boolean,
 *   onClose: () => void,
 *   onSaved?: (row: Record<string, unknown>) => void,
 * }} props
 */
export function FlagDrawer({ row, open, onClose, onSaved }) {
  const { t } = useTranslation('dataleaks')
  const { data: editionData } = useEdition()
  const keepsEvidence = dlpKeepsEvidence(editionData)
  const toast = useToast()
  const [detail, setDetail] = useState(null)
  const [loading, setLoading] = useState(false)
  const [caseStatus, setCaseStatus] = useState('open')
  const [assignee, setAssignee] = useState('')
  const [notes, setNotes] = useState('')
  const [techOpen, setTechOpen] = useState(false)
  const [baseline, setBaseline] = useState({ caseStatus: 'open', assignee: '', notes: '' })

  const selected = detail || row

  useEffect(() => {
    if (!open || !row?.id) {
      setDetail(null)
      return
    }
    setLoading(true)
    void getDlpEvent(row.id)
      .then((data) => {
        if (data?.item) {
          const merged = { ...row, ...data.item, case: data.case || data.item.case }
          setDetail(merged)
          const c = data.case || {}
          const status = String(c.case_status || 'open')
          const owner = c.assignee ? String(c.assignee) : ''
          const noteText = c.notes ? String(c.notes) : ''
          setCaseStatus(status)
          setAssignee(owner)
          setNotes(noteText)
          setBaseline({ caseStatus: status, assignee: owner, notes: noteText })
        }
      })
      .catch(() => setDetail(row))
      .finally(() => setLoading(false))
  }, [open, row])

  const saveMut = useMutation({
    mutationFn: () =>
      patchDlpEventCase(selected.id, {
        case_status: caseStatus,
        assignee,
        notes,
      }),
    onSuccess: (data) => {
      const c = data?.case || {}
      const next = { ...selected, case: { ...(selected.case || {}), ...c } }
      setDetail(next)
      setBaseline({
        caseStatus: String(c.case_status || caseStatus),
        assignee: c.assignee ? String(c.assignee) : '',
        notes: c.notes ? String(c.notes) : '',
      })
      onSaved?.(next)
      toast(t('reviewSaved'))
    },
    onError: (err) => toast(formatApiError(err) || t('reviewSaveFailed')),
  })

  const reviewDirty = useMemo(
    () =>
      caseStatus !== baseline.caseStatus || assignee !== baseline.assignee || notes !== baseline.notes,
    [caseStatus, assignee, notes, baseline],
  )

  if (!selected) return null

  const sens = flagSensitivityClass(selected)
  const dest = flagDestination(selected)
  const channelKey =
    dest.channel === 'email' ? 'channelEmail' : dest.channel === 'endpoint' ? 'channelEndpoint' : 'channelWeb'
  const honesty = caseTransferHonestyNote(selected)
  const evidence = caseEvidenceState(selected)
  const caseId = caseLinkedInvestigationId(selected)
  const classLabelKey = `class${sens.replace(/\s+/g, '')}`
  const classLabel = t(classLabelKey, { defaultValue: sens })
  const justification =
    typeof selected.justification === 'string' ? selected.justification.trim() : ''

  const reviewOptions = [
    { value: 'open', label: t('reviewToReview') },
    { value: 'under_review', label: t('reviewReviewing') },
    { value: 'resolved', label: t('reviewClosed') },
  ]

  return (
    <Drawer
      open={open}
      title={flagPrimaryLabel(selected)}
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button disabled={saveMut.isPending} onClick={() => saveMut.mutate()}>
            {saveMut.isPending ? t('common.saving') : t('reviewSave')}
          </Button>
        </>
      }
    >
      <UnsavedChangesGuard when={open && reviewDirty} />
      {loading ? <State kind="skeleton" title={t('flagsLoading')} /> : null}
      <div className="flex flex-col gap-4" data-testid="dlp-flag-drawer">
        <div className="flex flex-wrap items-center gap-2">
          <Chip tone="neutral">{classLabel}</Chip>
          <span className="text-sm text-ink-slate">
            {flagPersonPc(selected)} · {formatFlagTime(selected.timestamp, t)}
          </span>
        </div>
        {honesty ? (
          <Notice tone="info" title={t('detectOnlyBadge')}>
            {t(honesty.noteKey)}
          </Notice>
        ) : null}

        <section className="space-y-2">
          <h3 className="text-sm font-semibold text-ink">{t('drawerWhatFound')}</h3>
          <p className="text-sm text-ink-slate">{flagFindingSummary(selected, t)}</p>
          {Array.isArray(selected.masked_samples) && selected.masked_samples.length ? (
            <ul className="font-mono text-xs text-ink">
              {selected.masked_samples.map((sample) => (
                <li key={String(sample)} className="break-all">
                  {String(sample)}
                </li>
              ))}
            </ul>
          ) : null}
          {selected.triggered_rule ? (
            <div>
              <TriggerRuleBadge rule={selected.triggered_rule} />
            </div>
          ) : null}
        </section>

        <section className="space-y-2">
          <h3 className="text-sm font-semibold text-ink">{t('drawerWhereWent')}</h3>
          <p className="font-mono text-sm" dir="ltr">
            {dest.host}
          </p>
          <p className="text-sm text-ink-slate">
            {t(channelKey)} · {selected.filename_meta || selected.message_id || '—'}
          </p>
          {caseId ? (
            <p className="text-sm">
              <Link className="text-petrol underline" to={`/cases/${encodeURIComponent(caseId)}`}>
                {t('drawerCaseLink', { id: caseId })}
              </Link>
            </p>
          ) : (
            <p className="text-xs text-ink-slate">{t('drawerNoCase')}</p>
          )}
        </section>

        {justification ? (
          <section className="space-y-2" data-testid="dlp-flag-justification">
            <h3 className="text-sm font-semibold text-ink">{t('justification')}</h3>
            {justification === LEGACY_AGENT_JUSTIFICATION ? (
              <p className="text-sm text-ink-slate">{t('justificationNotSent')}</p>
            ) : (
              // The employee's own words: rendered as text (React escapes it), never as markup.
              <p className="whitespace-pre-wrap break-words text-sm text-ink" dir="auto">
                {justification}
              </p>
            )}
          </section>
        ) : null}

        <section className="space-y-2">
          <h3 className="text-sm font-semibold text-ink">{t('drawerEvidence')}</h3>
          {keepsEvidence ? (
            <Notice tone="warning" title={t('drawerEvidence')}>
              {t(evidence.evidenceLabelKey)}
            </Notice>
          ) : (
            <p className="text-sm text-ink-slate" data-testid="dlp-detect-only">
              {t('detectOnlyNoCopy')}
            </p>
          )}
        </section>

        <section className="space-y-3 border-t border-seam pt-4">
          <h3 className="text-sm font-semibold text-ink">{t('drawerReview')}</h3>
          <Segmented
            label={t('reviewStatus')}
            options={reviewOptions}
            value={caseStatus === 'dismissed' ? 'resolved' : caseStatus}
            onChange={setCaseStatus}
          />
          <Field
            id="dlp-review-assignee"
            label={t('reviewOwner')}
            value={assignee}
            onChange={(e) => setAssignee(e.target.value)}
          />
          <label className="flex flex-col gap-1 text-sm">
            <span className="text-ink-slate">{t('reviewNote')}</span>
            <textarea
              className="min-h-20 rounded-lg border border-seam bg-panel px-2.5 py-2 text-sm"
              value={notes}
              maxLength={4000}
              onChange={(e) => setNotes(e.target.value)}
            />
          </label>
        </section>

        <button
          type="button"
          className="text-start text-xs text-petrol underline"
          onClick={() => setTechOpen((v) => !v)}
        >
          {t('drawerTechDetails')}
        </button>
        {techOpen ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-2 font-mono text-xs text-ink-slate">
            <dt>correlation_id</dt>
            <dd className="break-all">{selected.correlation_id || '—'}</dd>
            <dt>scan_path</dt>
            <dd>{selected.scan_path || '—'}</dd>
            <dt>risk_action</dt>
            <dd>{selected.risk_action || '—'}</dd>
          </dl>
        ) : null}
      </div>
    </Drawer>
  )
}
