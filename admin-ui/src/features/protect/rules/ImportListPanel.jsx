import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { getWhitelistJob, postWhitelistTrancoRefresh, uploadWhitelistFile } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * Bulk allow-list import with pre-check, progress and completion states.
 * @param {{ onClose?: () => void, canEdit: boolean }} props
 */
export function ImportListPanel({ onClose, canEdit }) {
  const { t } = useTranslation('protect')
  const qc = useQueryClient()
  const [replace, setReplace] = useState(false)
  const [jobId, setJobId] = useState(null)
  const [confirmReplace, setConfirmReplace] = useState(null)
  const [precheck, setPrecheck] = useState(null)
  const [pendingFile, setPendingFile] = useState(null)
  const [sampleLines, setSampleLines] = useState([])

  const jobQ = useQuery({
    queryKey: ['admin', 'whitelist-job', jobId],
    queryFn: () => getWhitelistJob(jobId),
    enabled: Boolean(jobId),
    refetchInterval: (q) => {
      const s = q.state.data?.status
      return s === 'queued' || s === 'running' ? 2000 : false
    },
  })

  const uploadMut = useMutation({
    mutationFn: ({ file, replace: doReplace }) => uploadWhitelistFile(file, { replace: doReplace }),
    onSuccess: (res) => {
      if (res?.job_id) setJobId(res.job_id)
      setPrecheck(null)
      setPendingFile(null)
      setSampleLines([])
      qc.invalidateQueries({ queryKey: ['admin', 'whitelist'] })
    },
  })

  const trancoMut = useMutation({
    mutationFn: () => postWhitelistTrancoRefresh(),
    onSuccess: (res) => {
      if (res?.job_id) setJobId(res.job_id)
    },
  })

  async function readPrecheck(file) {
    const text = await file.text()
    const lines = text.split(/\r?\n/)
    let valid = 0
    let skipped = 0
    const reasons = { empty: 0, comment: 0, invalid: 0 }
    const samples = { empty: [], comment: [], invalid: [] }
    for (const line of lines) {
      const row = line.trim()
      if (!row) {
        skipped += 1
        reasons.empty += 1
        if (samples.empty.length < 2) samples.empty.push(line)
        continue
      }
      if (row.startsWith('#')) {
        skipped += 1
        reasons.comment += 1
        if (samples.comment.length < 2) samples.comment.push(row)
        continue
      }
      const host = row.replace(/^https?:\/\//i, '').split('/')[0]
      if (!/^[\w.-]+$/i.test(host)) {
        skipped += 1
        reasons.invalid += 1
        if (samples.invalid.length < 2) samples.invalid.push(row)
        continue
      }
      valid += 1
    }
    setPrecheck({ valid, skipped, reasons, fileName: file.name })
    setSampleLines([...samples.empty, ...samples.comment, ...samples.invalid].slice(0, 4))
    setPendingFile(file)
  }

  function onPickFile(e) {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file || !canEdit) return
    void readPrecheck(file)
  }

  function startImport() {
    if (!pendingFile) return
    if (replace) setConfirmReplace(pendingFile)
    else uploadMut.mutate({ file: pendingFile, replace: false })
  }

  const job = jobQ.data
  const busy = uploadMut.isPending || trancoMut.isPending

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-ink-slate">{t('import.subtitle')}</p>
      {!canEdit ? <Notice tone="viewOnly" title={t('import.readOnly')} /> : null}
      <label className="flex items-center gap-2 text-sm text-ink">
        <input
          type="checkbox"
          checked={replace}
          onChange={(e) => setReplace(e.target.checked)}
          disabled={!canEdit}
        />
        {t('import.replaceList')}
      </label>
      <div className="flex flex-wrap gap-2">
        <label className="inline-flex cursor-pointer items-center rounded-md border border-transparent bg-petrol-fill px-3.5 py-2 text-sm font-medium text-[var(--on-fill)] has-[:disabled]:opacity-50">
          <input type="file" accept=".txt,.csv" className="sr-only" onChange={onPickFile} disabled={!canEdit || busy} />
          {t('import.chooseFile')}
        </label>
        <Button variant="secondary" disabled={!canEdit || busy} onClick={() => trancoMut.mutate()}>
          {t('import.tranco')}
        </Button>
        {onClose ? (
          <Button variant="ghost" onClick={onClose}>
            {t('rules.cancel')}
          </Button>
        ) : null}
      </div>
      {precheck ? (
        <Notice tone="info" title={t('import.precheckTitle')}>
          {t('import.precheckBody', {
            valid: precheck.valid,
            skipped: precheck.skipped,
            empty: precheck.reasons.empty,
            comments: precheck.reasons.comment,
            invalid: precheck.reasons.invalid,
          })}
          {sampleLines.length ? (
            <pre className="mt-2 max-h-24 overflow-auto rounded bg-panel-sunk p-2 text-xs">{sampleLines.join('\n')}</pre>
          ) : null}
        </Notice>
      ) : null}
      {precheck && pendingFile ? (
        <Button variant="primary" disabled={!precheck.valid || busy} onClick={startImport}>
          {t('import.importCount', { count: precheck.valid })}
        </Button>
      ) : null}
      {jobId && jobQ.isPending ? <State kind="skeleton" title={t('import.running')} /> : null}
      {job ? (
        <Notice tone={job.status === 'failed' ? 'warning' : 'info'} title={t(`import.status_${job.status || 'unknown'}`)}>
          {job.message || t('import.jobProgress', { done: job.processed || 0, total: job.total || '…' })}
        </Notice>
      ) : null}
      {(uploadMut.error || trancoMut.error) && (
        <Notice tone="warning" title={t('import.failed')}>
          {formatApiError(uploadMut.error || trancoMut.error)}
        </Notice>
      )}
      <Dialog
        open={Boolean(confirmReplace)}
        title={t('import.replaceConfirmTitle')}
        description={t('import.replaceConfirmBody')}
        confirmText={confirmReplace?.name}
        danger
        onClose={() => setConfirmReplace(null)}
        onConfirm={() => {
          if (confirmReplace) uploadMut.mutate({ file: confirmReplace, replace: true })
          setConfirmReplace(null)
        }}
        confirmLabel={t('import.replaceConfirm')}
      />
    </div>
  )
}
