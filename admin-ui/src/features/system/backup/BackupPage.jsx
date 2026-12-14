import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DownloadIcon } from 'lucide-react'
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

export default function BackupPage() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const toast = useToast()
  const [restoreFile, setRestoreFile] = useState(null)
  const [downloading, setDownloading] = useState(null)
  const [downloadError, setDownloadError] = useState('')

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

  const restoreMut = useMutation({
    mutationFn: async (filename) =>
      (await api.post('/api/backup/restore', { filename, confirm: true })).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['backups', 'list'] })
      qc.invalidateQueries({ queryKey: ['admin'] })
      setRestoreFile(null)
      toast(t('backup.restored'))
    },
  })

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

  if (!isSuperadmin) return <Navigate to="/" replace />

  const rows = listQ.data?.backups ?? []

  return (
    <StandardPage
      title={t('backup.title')}
      subtitle={t('backup.subtitle')}
      honesty={t('backup.scopeDetail')}
      actions={
        <Button type="button" variant="primary" disabled={createMut.isPending} onClick={() => createMut.mutate()}>
          {createMut.isPending ? t('backup.working') : t('backup.createBackup')}
        </Button>
      }
    >
      <Notice tone="info" title={t('backup.scopeTitle')}>
        {t('backup.plainScope', {
          defaultValue:
            'This saves your allow and block lists, forced verdicts, and recent admin changes — not the whole appliance.',
        })}{' '}
        {t('backup.notFullRestore')}
      </Notice>

      {createMut.isError ? (
        <Notice tone="warning" title={t('backup.saveFailedTitle')}>
          {t('backup.saveFailed', { detail: formatApiError(createMut.error) })}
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
                    <Button type="button" variant="secondary" onClick={() => setRestoreFile(r.filename)}>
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
        open={Boolean(restoreFile)}
        onClose={() => setRestoreFile(null)}
        title={t('backup.restoreDialogTitle')}
        description={t('backup.restoreDialogDescription')}
        confirmLabel={restoreMut.isPending ? t('backup.restoring') : t('backup.confirmRestore')}
        confirmText="replace"
        confirmDisabled={restoreMut.isPending}
        danger
        onConfirm={() => restoreFile && restoreMut.mutate(restoreFile)}
      >
        {restoreFile ? <MonoText className="text-xs">{restoreFile}</MonoText> : null}
        <ul className="mt-3 list-disc ps-5 text-sm text-ink-slate">
          <li>{t('backup.restoreUnchangedCerts')}</li>
          <li>{t('backup.restoreUnchangedDisks')}</li>
          <li>{t('backup.restoreUnchangedIdentity')}</li>
        </ul>
        {restoreMut.isError ? (
          <Notice tone="warning" title={t('backup.saveFailedTitle')}>
            {t('backup.saveFailed', { detail: formatApiError(restoreMut.error) })}
          </Notice>
        ) : null}
      </Dialog>
    </StandardPage>
  )
}
