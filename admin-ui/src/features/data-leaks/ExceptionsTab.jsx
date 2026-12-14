import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { createDlpException, deleteDlpException, getDlpExceptions } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

const EX_KEY = ['admin', 'dlp-exceptions']

export default function ExceptionsTab() {
  const { t } = useTranslation('dataleaks')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [indicator, setIndicator] = useState('')
  const [ruleId, setRuleId] = useState('')
  const [reason, setReason] = useState('')
  const [pending, setPending] = useState(null)

  const exQ = useQuery({ queryKey: EX_KEY, queryFn: getDlpExceptions, staleTime: 30_000 })
  const items = exQ.data?.items ?? []

  const createMut = useMutation({
    mutationFn: () =>
      createDlpException({
        indicator: indicator.trim() || undefined,
        rule_id: ruleId.trim() || undefined,
        reason: reason.trim(),
      }),
    onSuccess: () => {
      setOpen(false)
      setIndicator('')
      setRuleId('')
      setReason('')
      toast(t('exceptionsSaved'))
      void qc.invalidateQueries({ queryKey: EX_KEY })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const deleteMut = useMutation({
    mutationFn: (id) => deleteDlpException(id),
    onSuccess: () => {
      setPending(null)
      toast(t('exceptionsDeleted'))
      void qc.invalidateQueries({ queryKey: EX_KEY })
    },
  })

  return (
    <div className="space-y-4">
      <Notice tone="info" title={t('exceptionsTitle')}>
        {t('exceptionsHint')}
      </Notice>
      <div className="flex justify-end">
        {canPolicyEdit ? (
          <Button onClick={() => setOpen(true)}>{t('exceptionsAdd')}</Button>
        ) : (
          <p className="text-xs text-ink-slate">{t('rulesReadOnly')}</p>
        )}
      </div>
      {exQ.isPending ? <TableSkeleton columns={3} /> : null}
      {exQ.isError ? (
        <State kind="error" title={t('exceptionsLoadError')} onAction={() => exQ.refetch()}>
          {formatApiError(exQ.error)}
        </State>
      ) : null}
      {!exQ.isPending && !exQ.isError && items.length === 0 ? (
        <State kind="empty" title={t('exceptionsEmpty')} />
      ) : null}
      {items.length ? (
        <Table>
          <TableFrame label={t('exceptionsTitle')}>
            <TableHead>
              <tr>
                <TableCell header>{t('exceptionsColIgnore')}</TableCell>
                <TableCell header>{t('exceptionsColControl')}</TableCell>
                <TableCell header>{t('exceptionsColReason')}</TableCell>
                {canPolicyEdit ? <TableCell header>{t('common.actions', { defaultValue: 'Actions' })}</TableCell> : null}
              </tr>
            </TableHead>
            <tbody>
              {items.map((row) => (
                <TableRow key={row.exception_id}>
                  <TableCell host className="max-w-[14rem] truncate">
                    {row.indicator || '—'}
                  </TableCell>
                  <TableCell host>{row.rule_id || '—'}</TableCell>
                  <TableCell>{row.reason || '—'}</TableCell>
                  {canPolicyEdit ? (
                    <TableCell>
                      <Button variant="ghost" onClick={() => setPending(row)}>
                        {t('common.delete')}
                      </Button>
                    </TableCell>
                  ) : null}
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
        </Table>
      ) : null}

      <Dialog open={open} title={t('exceptionsAdd')} onClose={() => setOpen(false)}>
        <div className="flex flex-col gap-3">
          <Field
            id="ex-indicator"
            label={t('exceptionsColIgnore')}
            value={indicator}
            onChange={(e) => setIndicator(e.target.value)}
          />
          <Field
            id="ex-rule"
            mono
            label={t('exceptionsColControl')}
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
          />
          <Field id="ex-reason" label={t('exceptionsColReason')} value={reason} onChange={(e) => setReason(e.target.value)} />
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              disabled={(!indicator.trim() && !ruleId.trim()) || !reason.trim() || createMut.isPending}
              onClick={() => createMut.mutate()}
            >
              {createMut.isPending ? t('common.saving') : t('common.save')}
            </Button>
          </div>
        </div>
      </Dialog>

      <Dialog
        open={Boolean(pending)}
        title={t('exceptionsDeleteTitle')}
        onClose={() => setPending(null)}
        danger
        confirmLabel={t('common.delete')}
        onConfirm={() => pending && deleteMut.mutate(pending.exception_id)}
      >
        {t('exceptionsDeleteBody')}
      </Dialog>
    </div>
  )
}
