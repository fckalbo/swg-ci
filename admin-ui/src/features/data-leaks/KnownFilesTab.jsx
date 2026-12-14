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
import { createDlpFingerprint, deleteDlpFingerprint, getDlpFingerprints } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

const FP_KEY = ['admin', 'dlp-fingerprints']
const CLASSES = ['Public', 'Internal', 'Confidential', 'Restricted']

export default function KnownFilesTab() {
  const { t } = useTranslation('dataleaks')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [hash, setHash] = useState('')
  const [cls, setCls] = useState('Confidential')
  const [pending, setPending] = useState(null)

  const fpQ = useQuery({ queryKey: FP_KEY, queryFn: getDlpFingerprints, staleTime: 30_000 })
  const items = fpQ.data?.items ?? []

  const createMut = useMutation({
    mutationFn: () =>
      createDlpFingerprint({ name: name.trim(), file_hash: hash.trim(), sensitivity_class: cls }),
    onSuccess: () => {
      setOpen(false)
      setName('')
      setHash('')
      toast(t('knownSaved'))
      void qc.invalidateQueries({ queryKey: FP_KEY })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const deleteMut = useMutation({
    mutationFn: (id) => deleteDlpFingerprint(id),
    onSuccess: () => {
      setPending(null)
      toast(t('knownDeleted'))
      void qc.invalidateQueries({ queryKey: FP_KEY })
    },
  })

  return (
    <div className="space-y-4">
      <Notice tone="info" title={t('knownTitle')}>
        {t('knownHint')}
      </Notice>
      <Notice tone="warning" title={t('knownColFlagsMonth')}>
        {t('knownFlagsGap')}
      </Notice>
      <div className="flex justify-end">
        {canPolicyEdit ? (
          <Button onClick={() => setOpen(true)}>{t('knownAdd')}</Button>
        ) : (
          <p className="text-xs text-ink-slate">{t('rulesReadOnly')}</p>
        )}
      </div>
      {fpQ.isPending ? <TableSkeleton columns={4} /> : null}
      {fpQ.isError ? (
        <State kind="error" title={t('knownLoadError')} onAction={() => fpQ.refetch()}>
          {formatApiError(fpQ.error)}
        </State>
      ) : null}
      {!fpQ.isPending && !fpQ.isError && items.length === 0 ? (
        <State kind="empty" title={t('knownEmpty')} />
      ) : null}
      {items.length ? (
        <Table>
          <TableFrame label={t('knownTitle')}>
            <TableHead>
              <tr>
                <TableCell header>{t('knownColName')}</TableCell>
                <TableCell header>{t('knownColClass')}</TableCell>
                <TableCell header>{t('knownColMatch')}</TableCell>
                <TableCell header>{t('knownColFlagsMonth')}</TableCell>
                {canPolicyEdit ? <TableCell header>{t('common.actions', { defaultValue: 'Actions' })}</TableCell> : null}
              </tr>
            </TableHead>
            <tbody>
              {items.map((row) => (
                <TableRow key={row.fingerprint_id || row.file_hash}>
                  <TableCell>{row.name || t('common.emptyValue')}</TableCell>
                  <TableCell>{row.sensitivity_class || '—'}</TableCell>
                  <TableCell>
                    {row.similarity_hash ? t('knownMatchSimilar') : t('knownMatchExact')}
                  </TableCell>
                  <TableCell>{t('knownFlagsUnavailable')}</TableCell>
                  {canPolicyEdit ? (
                    <TableCell>
                      <Button
                        variant="ghost"
                        onClick={() =>
                          setPending({ id: row.fingerprint_id, name: row.name || row.file_hash })
                        }
                      >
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

      <Dialog open={open} title={t('knownAdd')} onClose={() => setOpen(false)}>
        <AddFingerprintForm
          name={name}
          hash={hash}
          cls={cls}
          onName={setName}
          onHash={setHash}
          onCls={setCls}
          onCancel={() => setOpen(false)}
          onSave={() => createMut.mutate()}
          saving={createMut.isPending}
          t={t}
        />
      </Dialog>

      <Dialog
        open={Boolean(pending)}
        title={t('knownDeleteTitle')}
        onClose={() => setPending(null)}
        danger
        confirmLabel={t('common.delete')}
        onConfirm={() => pending && deleteMut.mutate(pending.id)}
      >
        {t('knownDeleteBody', { name: pending?.name ?? '' })}
      </Dialog>
    </div>
  )
}

/** @param {object} props */
function AddFingerprintForm({ name, hash, cls, onName, onHash, onCls, onCancel, onSave, saving, t }) {
  return (
    <div className="flex flex-col gap-3">
      <Field id="fp-name" label={t('knownColName')} value={name} onChange={(e) => onName(e.target.value)} />
      <Field id="fp-hash" mono label="SHA-256" value={hash} onChange={(e) => onHash(e.target.value)} />
      <label className="text-sm">
        <span className="text-ink-slate">{t('knownColClass')}</span>
        <select
          className="mt-1 w-full rounded-md border border-seam bg-panel px-2 py-1.5"
          value={cls}
          onChange={(e) => onCls(e.target.value)}
        >
          {CLASSES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </label>
      <div className="flex justify-end gap-2">
        <Button variant="secondary" onClick={onCancel}>
          {t('common.cancel')}
        </Button>
        <Button disabled={hash.trim().length < 16 || saving} onClick={onSave}>
          {saving ? t('common.saving') : t('common.save')}
        </Button>
      </div>
    </div>
  )
}
