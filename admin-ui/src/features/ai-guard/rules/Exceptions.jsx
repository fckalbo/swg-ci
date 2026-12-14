import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ConfirmActionDialog } from '@/components/ConfirmActionDialog.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { createException, deleteException } from '../api.js'
import { DAYS_MAX, DAYS_MIN, exceptionDaysError } from '../lib/rulesForm.js'

const TYPES = ['card_number', 'bank_account', 'national_id', 'secret_key', 'password', 'business_id', 'classification', 'custom_rule']
const KINDS = ['user', 'pc', 'group']
const inputClass =
  'min-h-9 w-full rounded-md border border-seam-strong bg-panel px-2 py-1 text-[0.8125rem] text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-petrol'

function AddDialog({ onClose, write, revision, groupsAvailable, pending }) {
  const { t } = useTranslation()
  const [kind, setKind] = useState('user')
  const [subject, setSubject] = useState('')
  const [reasons, setReasons] = useState([])
  const [days, setDays] = useState('30')
  const [why, setWhy] = useState('')
  const daysError = exceptionDaysError(days)
  const ready = subject.trim() !== '' && reasons.length > 0 && why.trim() !== '' && daysError === '' && !pending

  async function submit() {
    const ok = await write(() =>
      createException({ revision, kind, subject: subject.trim(), reasons, days: Number(days), why: why.trim() }),
    )
    if (ok) onClose()
  }

  return (
    <Dialog
      open
      title={t('ai.rules.exceptions.add')}
      onClose={onClose}
      onConfirm={submit}
      confirmLabel={t('ai.rules.exceptions.addCta')}
      confirmDisabled={!ready}
    >
      <div className="flex flex-col gap-3">
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t('ai.rules.exceptions.kindLabel')}
          <select className={inputClass} aria-label={t('ai.rules.exceptions.kindLabel')} value={kind}
            onChange={(e) => setKind(e.target.value)}>
            {KINDS.map((k) => (
              <option key={k} value={k} disabled={k === 'group' && !groupsAvailable}>{t(`ai.rules.exceptions.kind.${k}`)}</option>
            ))}
          </select>
        </label>
        {groupsAvailable ? null : (
          <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.exceptions.groupDisabled')}</p>
        )}
        {kind === 'user' ? <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.exceptions.userHint')}</p> : null}
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t(`ai.rules.exceptions.subject.${kind}`)}
          <input className={inputClass} dir="ltr" maxLength={255} aria-label={t(`ai.rules.exceptions.subject.${kind}`)}
            value={subject} onChange={(e) => setSubject(e.target.value)} />
        </label>
        <fieldset className="flex flex-col gap-1">
          <legend className="text-[0.8125rem] font-medium text-ink">{t('ai.rules.exceptions.types')}</legend>
          {TYPES.map((type) => (
            <label key={type} className="flex items-center gap-2 text-[0.8125rem] text-ink">
              <input type="checkbox" checked={reasons.includes(type)}
                onChange={(e) => setReasons((r) => (e.target.checked ? [...r, type] : r.filter((x) => x !== type)))} />
              {t(`ai.rules.type.${type}`)}
            </label>
          ))}
        </fieldset>
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t('ai.rules.exceptions.days')}
          <input className={inputClass} type="number" min={DAYS_MIN} max={DAYS_MAX} aria-label={t('ai.rules.exceptions.days')}
            value={days} onChange={(e) => setDays(e.target.value)} />
        </label>
        {daysError ? <p className="text-[0.8125rem] text-block" role="alert">{t('ai.rules.exceptions.daysError')}</p> : null}
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t('ai.rules.exceptions.reason')}
          <textarea className={inputClass} rows={2} maxLength={200} dir="auto" aria-label={t('ai.rules.exceptions.reason')}
            value={why} onChange={(e) => setWhy(e.target.value)} />
        </label>
      </div>
    </Dialog>
  )
}

/** Section 3: exceptions. A dropped group exception says "Not applied" so it is never shown as active. */
export function Exceptions({ data, canEdit, write, pending }) {
  const { t, i18n } = useTranslation()
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState(null)
  const rows = data.exceptions ?? []
  const date = (ts) => new Date(ts * 1000).toLocaleDateString(i18n.language)

  return (
    <section className="flex flex-col gap-3" aria-labelledby="ai-rules-exceptions">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="ai-rules-exceptions" className="text-base font-semibold text-ink">{t('ai.rules.exceptions.title')}</h2>
        {canEdit ? <Button onClick={() => setAdding(true)}>{t('ai.rules.exceptions.add')}</Button> : null}
      </div>
      <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.exceptions.note')}</p>
      {rows.length === 0 ? (
        <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.exceptions.empty')}</p>
      ) : (
        <Table>
          <TableFrame label={t('ai.rules.exceptions.tableLabel')}>
            <TableHead>
              <tr>
                {['kind', 'subject', 'types', 'expires', 'by', 'reason'].map((c) => (
                  <TableCell header key={c}>{t(`ai.rules.exceptions.col.${c}`)}</TableCell>
                ))}
                {canEdit ? <TableCell header><span className="sr-only">{t('ai.rules.exceptions.delete')}</span></TableCell> : null}
              </tr>
            </TableHead>
            <tbody>
              {rows.map((ex) => (
                <TableRow key={ex.id}>
                  <TableCell>{t(`ai.rules.exceptions.kind.${ex.kind}`, { defaultValue: ex.kind })}</TableCell>
                  <TableCell><span dir="ltr" className="font-mono text-xs">{ex.subject}</span></TableCell>
                  <TableCell>{(ex.reasons ?? []).map((r) => t(`ai.rules.type.${r}`, { defaultValue: r })).join(', ')}</TableCell>
                  <TableCell>
                    {date(ex.expires_at)}
                    {ex.expired ? <> <Chip tone="neutral">{t('ai.rules.exceptions.expired')}</Chip></> : null}
                  </TableCell>
                  <TableCell>{ex.created_by}</TableCell>
                  <TableCell>
                    <div>{ex.why}</div>
                    {ex.not_applied ? (
                      <div className="mt-1">
                        <Chip tone="safe">
                          {t('ai.rules.exceptions.notApplied', {
                            reason: t(`ai.rules.exceptions.notAppliedReason.${ex.not_applied}`, { defaultValue: ex.not_applied }),
                          })}
                        </Chip>
                      </div>
                    ) : null}
                  </TableCell>
                  {canEdit ? (
                    <TableCell>
                      <Button variant="danger-outline" disabled={pending} onClick={() => setRemoving(ex)}>
                        {t('ai.rules.exceptions.delete')}
                      </Button>
                    </TableCell>
                  ) : null}
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
        </Table>
      )}

      {adding ? (
        <AddDialog onClose={() => setAdding(false)} write={write} revision={data.revision}
          groupsAvailable={Boolean(data.groups_available)} pending={pending} />
      ) : null}

      <ConfirmActionDialog
        open={Boolean(removing)}
        onOpenChange={(open) => {
          if (!open) setRemoving(null)
        }}
        title={t('ai.rules.exceptions.deleteConfirm')}
        confirmLabel={t('ai.rules.exceptions.delete')}
        isPending={pending}
        onConfirm={() => {
          const ex = removing
          setRemoving(null)
          if (ex) void write(() => deleteException(ex.id, data.revision))
        }}
      />
    </section>
  )
}
