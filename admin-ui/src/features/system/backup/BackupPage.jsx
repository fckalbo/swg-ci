import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DownloadIcon, UploadIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Navigate } from 'react-router-dom'
import { NOT_IN_BACKUP_IDS } from './notInBackup.js'

export default function BackupPage() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const toast = useToast()
  const fileInputRef = useRef(null)
  const [restoreFile, setRestoreFile] = useState(null)
  const [integritySkipPending, setIntegritySkipPending] = useState(false)
  const [restoreError, setRestoreError] = useState('')
  const [downloading, setDownloading] = useState(null)
  const [downloadError, setDownloadError] = useState('')
  const [uploadError, setUploadError] = useState('')
  // Every warning of the last restore, in the answer's order (row 16: not only warnings[0]).
  const [restoreWarnings, setRestoreWarnings] = useState([])
  // W8-RESTORE-PROBLEM-TONE: warnings other than W9's fixed not-in-backup notice (always the last entry when the
  // answer has not_in_backup). Any of them keeps the warning tone and the "with problems" toast.
  const [restoreProblemCount, setRestoreProblemCount] = useState(0)

  function isMissingIntegrityError(err) {
    const detail = String(err?.response?.data?.detail ?? formatApiError(err) ?? '').toLowerCase()
    return detail.includes('missing integrity')
  }

  const listQ = useQuery({
    queryKey: ['backups', 'list'],
    queryFn: async () => (await api.get('/api/backups')).data,
    enabled: isSuperadmin,
  })

  const createMut = useMutation({
    mutationFn: async () => (await api.post('/api/backup/create')).data,
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ['backups', 'list'] })
      const c = data?.counts || {}
      if (c.whitelist != null || c.blocklist != null) {
        toast(
          t('backup.createdWithCounts', {
            defaultValue: 'Backup created — {{allow}} allow · {{block}} block · {{forced}} forced',
            allow: c.whitelist ?? 0,
            block: c.blocklist ?? 0,
            forced: c.overrides ?? 0,
          }),
        )
      } else {
        toast(t('backup.createdToast'))
      }
    },
    onError: (err) => toast(t('backup.saveFailed', { detail: formatApiError(err) })),
  })

  const uploadMut = useMutation({
    mutationFn: async (file) => {
      const form = new FormData()
      form.append('file', file)
      const { data } = await api.post('/api/backup/upload', form, {
        timeout: 120_000,
        transformRequest: [
          (body, headers) => {
            if (body instanceof FormData) {
              delete headers['Content-Type']
            }
            return body
          },
        ],
      })
      return data
    },
    onSuccess: (data) => {
      setUploadError('')
      qc.invalidateQueries({ queryKey: ['backups', 'list'] })
      toast(
        t('backup.uploadedToast', {
          defaultValue: 'Backup uploaded — {{filename}}',
          filename: data?.filename || '',
        }),
      )
    },
    onError: (err) => {
      setUploadError(formatApiError(err))
    },
  })

  const restoreMut = useMutation({
    mutationFn: async ({ filename, skipIntegrityConfirm = false }) => {
      // Match API: missing integrity (pre-r1.1.0) is warn+confirm, not a hard block.
      // Wrong/present digest still refuses before restore.
      if (!skipIntegrityConfirm) {
        try {
          await api.post('/api/backup/verify', { filename })
        } catch (err) {
          if (isMissingIntegrityError(err)) {
            const skip = new Error('MISSING_INTEGRITY')
            skip.code = 'MISSING_INTEGRITY'
            skip.cause = err
            throw skip
          }
          throw err
        }
      }
      return (await api.post('/api/backup/restore', { filename, confirm: true })).data
    },
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ['backups', 'list'] })
      qc.invalidateQueries({ queryKey: ['admin'] })
      const warnings = Array.isArray(data?.warnings) ? data.warnings.filter(Boolean) : []
      setRestoreFile(null)
      setIntegritySkipPending(false)
      setRestoreError('')
      const hasNotInBackup = Array.isArray(data?.not_in_backup) && data.not_in_backup.length > 0
      const problems = Math.max(0, warnings.length - (hasNotInBackup ? 1 : 0))
      setRestoreWarnings(warnings)
      setRestoreProblemCount(problems)
      toast(problems > 0 ? t('backup.restoredWithProblems') : t('backup.restored'))
    },
    onError: (err) => {
      if (err?.code === 'MISSING_INTEGRITY' || err?.message === 'MISSING_INTEGRITY') {
        setIntegritySkipPending(true)
        setRestoreError('')
        return
      }
      setRestoreError(formatApiError(err))
      setRestoreWarnings([])
      setRestoreProblemCount(0)
    },
  })

  function closeRestoreDialog() {
    setRestoreFile(null)
    setIntegritySkipPending(false)
    setRestoreError('')
    setRestoreWarnings([])
    setRestoreProblemCount(0)
    restoreMut.reset()
  }

  async function downloadBackup(filename) {
    if (!filename || downloading) return
    setDownloadError('')
    setDownloading(filename)
    try {
      const path = `/api/backup/download/${encodeURIComponent(filename)}`
      const { data } = await api.get(path, { responseType: 'blob' })
      const url = URL.createObjectURL(data)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
    } catch (err) {
      setDownloadError(formatApiError(err))
    } finally {
      setDownloading(null)
    }
  }

  function onUploadPicked(event) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setUploadError('')
    uploadMut.mutate(file)
  }

  if (!isSuperadmin) return <Navigate to="/" replace />

  const rows = listQ.data?.backups ?? []

  return (
    <StandardPage
      title={t('backup.title')}
      subtitle={t('backup.subtitle')}
      honesty={t('backup.scopeDetail')}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json.gz,application/gzip"
            className="sr-only"
            aria-label={t('backup.uploadAria', { defaultValue: 'Upload backup file' })}
            onChange={onUploadPicked}
          />
          <Button
            type="button"
            variant="secondary"
            disabled={uploadMut.isPending}
            onClick={() => fileInputRef.current?.click()}
          >
            <UploadIcon className="size-3.5" aria-hidden />
            {uploadMut.isPending ? t('backup.uploading') : t('backup.upload')}
          </Button>
          <Button type="button" variant="primary" disabled={createMut.isPending} onClick={() => createMut.mutate()}>
            {createMut.isPending ? t('backup.working') : t('backup.createBackup')}
          </Button>
        </div>
      }
    >
      <Notice tone="info" title={t('backup.scopeTitle')}>
        {t('backup.plainScope', {
          defaultValue:
            'This saves your allow and block lists, forced verdicts, and recent admin changes — not the whole appliance.',
        })}{' '}
        {t('backup.notFullRestore')}
      </Notice>

      {/* Row 16: static, so it reads the same before and after a restore. Notice's body is a <p>, so the
          list sits beside it, never inside (#373 review P2). */}
      <div data-testid="backup-not-in-backup">
        <Notice tone="info" title={t('backup.notInBackup.title')}>
          {t('backup.notInBackup.body')}
        </Notice>
        <ul className="mt-2 list-disc ps-9 text-[0.8125rem] text-ink-slate">
          {NOT_IN_BACKUP_IDS.map((id) => (
            <li key={id}>{t(`backup.notInBackup.items.${id}`)}</li>
          ))}
        </ul>
      </div>

      {restoreWarnings.length > 0 ? (
        <div data-testid="backup-restore-warnings">
          <Notice tone={restoreProblemCount > 0 ? 'warning' : 'info'} title={t('backup.restoreWarningsTitle')} />
          <ul className="mt-2 list-disc ps-9 text-[0.8125rem] text-ink-slate">
            {restoreWarnings.map((w, i) => (
              <li key={`${i}-${w}`}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}
      {createMut.isError ? (
        <Notice tone="warning" title={t('backup.saveFailedTitle')}>
          {t('backup.saveFailed', { detail: formatApiError(createMut.error) })}
        </Notice>
      ) : null}
      {uploadError ? (
        <Notice tone="warning" title={t('backup.uploadFailed')}>
          {t('backup.saveFailed', { detail: uploadError })}
        </Notice>
      ) : null}
      {downloadError ? (
        <Notice tone="warning" title={t('backup.downloadFailed')}>
          {downloadError}
        </Notice>
      ) : null}

      {listQ.isPending ? <TableSkeleton rows={4} /> : null}
      {listQ.isError ? (
        <State kind="error" title={t('backup.listError')}>
          {formatApiError(listQ.error)}
        </State>
      ) : null}
      {!listQ.isPending && !listQ.isError && rows.length === 0 ? (
        <State kind="empty" title={t('backup.emptyTitle')}>
          {t('backup.emptySubtitle')}
        </State>
      ) : null}
      {rows.length > 0 ? (
        <TableFrame label={t('backup.archivesTitle')}>
          <TableHead>
            <tr>
              <TableCell header>{t('backup.colFile')}</TableCell>
              <TableCell header>{t('backup.colCreated')}</TableCell>
              <TableCell header>{t('backup.colRules')}</TableCell>
              <TableCell header className="text-end">
                {t('backup.colActions')}
              </TableCell>
            </tr>
          </TableHead>
          <tbody>
            {rows.map((r) => (
              <TableRow key={r.filename}>
                <TableCell>
                  <MonoText className="text-xs">{r.filename}</MonoText>
                </TableCell>
                <TableCell>
                  {r.created_at ? new Date(r.created_at).toLocaleString() : t('common.emptyValue')}
                </TableCell>
                <TableCell>
                  {r.counts || r.manifest?.redis_policies ? (
                    <span className="text-sm tabular-nums">
                      {(() => {
                        const c = r.counts || r.manifest?.redis_policies || {}
                        const allow = c.whitelist ?? c.allow ?? 0
                        const block = c.blocklist ?? c.block ?? 0
                        const forced = c.overrides ?? c.forced ?? 0
                        return t('backup.ruleCounts', {
                          defaultValue: '{{allow}} allow · {{block}} block · {{forced}} forced',
                          allow,
                          block,
                          forced,
                        })
                      })()}
                    </span>
                  ) : (
                    t('backup.rulesNotAvailable')
                  )}
                </TableCell>
                <TableCell className="text-end">
                  <div className="flex justify-end gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={downloading === r.filename}
                      onClick={() => downloadBackup(r.filename)}
                    >
                      <DownloadIcon className="size-3.5" aria-hidden />
                      {t('backup.download')}
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      onClick={() => {
                        setIntegritySkipPending(false)
                        setRestoreError('')
                        setRestoreWarnings([])
                        setRestoreProblemCount(0)
                        restoreMut.reset()
                        setRestoreFile(r.filename)
                      }}
                    >
                      {t('backup.restore')}
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </tbody>
        </TableFrame>
      ) : null}

      <Dialog
        key={integritySkipPending ? 'integrity-warn' : 'restore'}
        open={Boolean(restoreFile)}
        onClose={closeRestoreDialog}
        title={integritySkipPending ? t('backup.integrityMissingTitle') : t('backup.restoreDialogTitle')}
        description={
          integritySkipPending ? t('backup.integrityMissingDescription') : t('backup.restoreDialogDescription')
        }
        confirmLabel={
          restoreMut.isPending
            ? t('backup.restoring')
            : integritySkipPending
              ? t('backup.confirmSkipIntegrity')
              : t('backup.confirmRestore')
        }
        confirmText={integritySkipPending ? 'continue' : 'replace'}
        confirmDisabled={restoreMut.isPending}
        danger
        onConfirm={() => {
          if (!restoreFile) return
          restoreMut.mutate({
            filename: restoreFile,
            skipIntegrityConfirm: integritySkipPending,
          })
        }}
      >
        {restoreFile ? <MonoText className="text-xs">{restoreFile}</MonoText> : null}
        {integritySkipPending ? (
          <div className="mt-3">
            <Notice tone="warning" title={t('backup.integrityMissingTitle')}>
              {t('backup.integrityMissingWarning')}
            </Notice>
          </div>
        ) : (
          <ul className="mt-3 list-disc ps-5 text-sm text-ink-slate">
            <li>{t('backup.restoreUnchangedCerts')}</li>
            <li>{t('backup.restoreUnchangedDisks')}</li>
            <li>{t('backup.restoreUnchangedIdentity')}</li>
            <li>{t('backup.verifyBeforeRestore')}</li>
          </ul>
        )}
        {restoreError ? (
          <Notice tone="warning" title={t('backup.saveFailedTitle')}>
            {t('backup.saveFailed', { detail: restoreError })}
          </Notice>
        ) : null}
      </Dialog>
    </StandardPage>
  )
}
