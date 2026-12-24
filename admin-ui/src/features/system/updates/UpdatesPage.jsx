import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, Navigate } from 'react-router-dom'
import { RotateCcwIcon, ShieldCheckIcon, UploadIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { LongTask } from '@/shared/ui/LongTask.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { applyUpdateFile, getUpdateStatus, rollbackUpdate, uploadUpdateFile, verifyUpdateFile } from './api.js'

/** Phases during which the host is changing the appliance (state.json, appliance-cli/internal/update/state.go). */
export const ACTIVE_PHASES = new Set([
  'verifying',
  'staging',
  'snapshotting',
  'loading_images',
  'installing_config',
  'migrating',
  'writing_release_env',
  'restarting',
  'health_wait',
  'rolling_back',
])

const PHASE_KEYS = {
  idle: 'update.phase.idle',
  verifying: 'update.phase.verifying',
  verified: 'update.phase.verified',
  staging: 'update.phase.staging',
  snapshotting: 'update.phase.snapshotting',
  loading_images: 'update.phase.loadingImages',
  installing_config: 'update.phase.installingConfig',
  migrating: 'update.phase.migrating',
  writing_release_env: 'update.phase.writingRelease',
  restarting: 'update.phase.restarting',
  health_wait: 'update.phase.healthWait',
  health_ok: 'update.phase.healthOk',
  done: 'update.phase.done',
  failed: 'update.phase.failed',
  rolling_back: 'update.phase.rollingBack',
}

/** Single-node layouts take filtering offline during the restart (sidecar update_api._ha_peer_ok). */
export function isSingleNode(layout) {
  return !layout || layout === 'standard' || layout === 'lite'
}

/** Two release versions name the same release (a leading "r" is not part of the number). */
export function sameRelease(a, b) {
  const norm = (v) => String(v || '').trim().replace(/^[rR]/, '')
  return Boolean(norm(a)) && norm(a) === norm(b)
}

/**
 * Whether rolling back would change anything: the host says so (rollback_available, W4-U rollback
 * slots); an older host is judged by the versions (a kept version equal to the installed one offers
 * nothing; an unknown one might still differ, so it is offered).
 */
export function rollbackOffered(status, kept, previous) {
  if (!kept) return false
  if (typeof status?.rollback_available === 'boolean') return status.rollback_available
  return !sameRelease(previous, status?.installed_release_version)
}

/** The page polls while something runs on the host, so the Long task stays current. */
export function isRunning(status) {
  if (!status) return false
  const st = status.task?.state
  return Boolean(status.busy) || ACTIVE_PHASES.has(status.phase) || st === 'running' || st === 'waiting'
}

function formatBytes(n) {
  const v = Number(n)
  if (!Number.isFinite(v) || v < 0) return ''
  return new Intl.NumberFormat(undefined, { style: 'unit', unit: 'megabyte', maximumFractionDigits: 1 }).format(
    v / (1024 * 1024),
  )
}

export default function UpdatesPage() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const toast = useToast()
  const fileInputRef = useRef(null)
  const [progress, setProgress] = useState(null)
  const [uploaded, setUploaded] = useState(null)
  const [verified, setVerified] = useState(null)
  const [pickError, setPickError] = useState('')
  const [applyOpen, setApplyOpen] = useState(false)
  const [rollbackOpen, setRollbackOpen] = useState(false)

  const statusQ = useQuery({
    queryKey: ['update', 'status'],
    queryFn: getUpdateStatus,
    enabled: isSuperadmin,
    refetchInterval: (q) => (isRunning(q.state.data) ? 3000 : false),
  })
  const status = statusQ.data

  const uploadMut = useMutation({
    mutationFn: (file) => uploadUpdateFile(file, (done, total) => setProgress({ done, total })),
    onSuccess: (data) => {
      setUploaded(data)
      setVerified(null)
      setProgress(null)
      qc.invalidateQueries({ queryKey: ['update', 'status'] })
    },
    onError: () => setProgress(null),
  })

  const verifyMut = useMutation({
    mutationFn: (uploadId) => verifyUpdateFile(uploadId),
    onSuccess: (data) => setVerified(data),
    onError: () => setVerified(null),
  })

  const applyMut = useMutation({
    mutationFn: (uploadId) => applyUpdateFile(uploadId),
    onSuccess: () => {
      setApplyOpen(false)
      // The host removes the update file when the install ends: from now on follow its report.
      setUploaded(null)
      setVerified(null)
      toast(t('update.applyStarted'))
      qc.invalidateQueries({ queryKey: ['update', 'status'] })
    },
  })

  const rollbackMut = useMutation({
    mutationFn: () => rollbackUpdate(),
    onSuccess: () => {
      setRollbackOpen(false)
      toast(t('update.rollbackStarted'))
      qc.invalidateQueries({ queryKey: ['update', 'status'] })
    },
  })

  if (!isSuperadmin) return <Navigate to="/" replace />

  if (statusQ.isPending) {
    return (
      <StandardPage title={t('update.pageTitle')} subtitle={t('update.intro')}>
        <State kind="loading" />
      </StandardPage>
    )
  }
  if (statusQ.isError || !status) {
    return (
      <StandardPage title={t('update.pageTitle')} subtitle={t('update.intro')}>
        <State kind="error" title={t('update.statusError')}>
          {formatApiError(statusQ.error)}
        </State>
      </StandardPage>
    )
  }

  const running = isRunning(status)
  const hostOk = Boolean(status.host_available)
  const maxBytes = Number(status.upload_max_bytes) || 0
  // The host keeps the last stored file across page loads; this session's upload wins.
  const current = uploaded || status.upload || null
  const currentId = current?.upload_id || ''
  const verifiedHere = Boolean(verified && verified.upload_id === currentId)
  const verifiedWarnings = verifiedHere ? updateWarnings(verified.warnings) : []
  const version = status.installed_release_version || t('update.versionUnknown')
  const phase = status.phase || 'idle'
  // The kept slot rollback restores (host previous/release.env); its version may be unknown.
  // A host that does not report previous_kept: a named previous version means a kept slot.
  const previous = status.previous_version || ''
  const kept = status.previous_kept ?? Boolean(previous)
  // Never "Roll back to <the version running now>": that rollback would do nothing.
  const offerRollback = rollbackOffered(status, kept, previous)
  const rollbackOfferLabel = previous
    ? t('update.rollbackOffer', { previous_version: previous })
    : t('update.rollbackOfferUnknown')

  function onPicked(event) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setPickError('')
    uploadMut.reset()
    verifyMut.reset()
    if (maxBytes && file.size > maxBytes) {
      setPickError(t('update.tooLarge', { max: formatBytes(maxBytes) }))
      return
    }
    if (!file.size) {
      setPickError(t('update.emptyFile'))
      return
    }
    setProgress({ done: 0, total: file.size })
    uploadMut.mutate(file)
  }

  const pct =
    progress && progress.total > 0 ? Math.min(99, Math.floor((progress.done * 100) / progress.total)) : null

  return (
    <StandardPage title={t('update.pageTitle')} subtitle={t('update.intro')} honesty={t('update.honesty')}>
      <section className="rounded-lg border border-seam bg-panel p-4" aria-labelledby="update-installed">
        <h2 id="update-installed" className="text-[15px] font-semibold">
          {t('update.installedTitle')}
        </h2>
        <p className="mt-2 text-sm" data-testid="update-current">
          {t('update.current', { version })}
        </p>
        {status.installed_image_tag && status.installed_image_tag !== 'unknown' ? (
          <p className="mt-1 text-xs text-ink-slate">
            {t('update.imageTag')} <MonoText className="text-xs">{status.installed_image_tag}</MonoText>
          </p>
        ) : null}
        <p className="mt-1 text-sm" data-testid="update-phase">
          {t('update.phaseLabel', { phase: t(PHASE_KEYS[phase] || 'update.phase.unknown') })}
        </p>
        <p className="mt-1 text-sm text-ink-slate" data-testid="update-previous">
          {!kept
            ? t('update.noPrevious')
            : !previous
              ? t('update.previousKeptUnknown')
              : offerRollback
                ? t('update.previousKept', { version: previous })
                : t('update.previousIsCurrent', { version: previous })}
        </p>
      </section>

      {!hostOk ? (
        <Notice tone="warning" title={t('update.hostUnavailableTitle')}>
          {t('update.hostUnavailable')}
        </Notice>
      ) : null}

      {status.task ? (
        <LongTask
          task={status.task}
          size="page"
          onCheckAgain={() => statusQ.refetch()}
        />
      ) : null}

      {hostOk ? (
        <>
          <Notice tone="warning" title={t('update.beforeTitle')}>
            {isSingleNode(status.layout) ? t('update.downtimeLite') : t('update.haPeerIfHealthy')}{' '}
            {t('update.noPowerOff')}
          </Notice>

          <section className="rounded-lg border border-seam bg-panel p-4" aria-labelledby="update-file">
            <h2 id="update-file" className="text-[15px] font-semibold">
              {t('update.fileTitle')}
            </h2>
            <p className="mt-1 text-sm text-ink-slate">{t('update.fileHelp', { max: formatBytes(maxBytes) })}</p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept=".tar,application/x-tar"
                className="sr-only"
                aria-label={t('update.chooseAria')}
                onChange={onPicked}
              />
              <Button
                type="button"
                variant="secondary"
                disabled={uploadMut.isPending || running}
                onClick={() => fileInputRef.current?.click()}
              >
                <UploadIcon className="size-3.5" aria-hidden />
                {uploadMut.isPending ? t('update.uploading') : t('update.choose')}
              </Button>
            </div>
            {uploadMut.isPending && progress ? (
              <p className="mt-2 text-xs tabular-nums text-ink-slate" role="status" data-testid="update-progress">
                {t('update.uploadProgress', {
                  done: formatBytes(progress.done),
                  total: formatBytes(progress.total),
                  pct: pct ?? 0,
                })}
              </p>
            ) : null}
            {pickError ? (
              <div className="mt-3">
                <Notice tone="warning" title={t('update.uploadFailed')}>
                  {pickError}
                </Notice>
              </div>
            ) : null}
            {uploadMut.isError ? (
              <div className="mt-3">
                <Notice tone="warning" title={t('update.uploadFailed')}>
                  {formatApiError(uploadMut.error)}
                </Notice>
              </div>
            ) : null}
            {current ? (
              <p className="mt-3 text-sm" data-testid="update-stored">
                {t('update.stored', { size: formatBytes(current.bytes), files: current.members ?? 0 })}
              </p>
            ) : null}
          </section>

          {current ? (
            <section className="rounded-lg border border-seam bg-panel p-4" aria-labelledby="update-check">
              <h2 id="update-check" className="text-[15px] font-semibold">
                {t('update.checkTitle')}
              </h2>
              <p className="mt-1 text-sm text-ink-slate">{t('update.checkHelp')}</p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  disabled={verifyMut.isPending || running}
                  onClick={() => verifyMut.mutate(currentId)}
                >
                  <ShieldCheckIcon className="size-3.5" aria-hidden />
                  {verifyMut.isPending ? t('update.checking') : t('update.check')}
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  disabled={!verifiedHere || running || applyMut.isPending}
                  onClick={() => {
                    applyMut.reset()
                    setApplyOpen(true)
                  }}
                >
                  {t('update.install')}
                </Button>
              </div>
              {!verifiedHere ? <p className="mt-2 text-xs text-ink-slate">{t('update.installNeedsCheck')}</p> : null}
              {verifyMut.isError ? (
                <div className="mt-3">
                  <Notice tone="warning" title={t('update.refuseUnverified')}>
                    {formatApiError(verifyMut.error)}
                  </Notice>
                </div>
              ) : null}
              {verifiedHere ? (
                <div className="mt-3 space-y-3">
                  <Notice tone="info" title={t('update.verifiedTitle')}>
                    {t('update.verified', { version: verified.release_version || '', edition: verified.edition || '' })}
                  </Notice>
                  {verified.agent_deferred ? <Notice tone="info">{t('update.agentDeferred')}</Notice> : null}
                  {verifiedWarnings.length > 0 ? (
                    // W9-4 §7.1: the host's pre-check warnings (plain sentences from `amastan update`);
                    // they never block Install.
                    <div data-testid="update-warnings">
                      <Notice tone="warning">
                        <ul className="space-y-1">
                          {verifiedWarnings.map((w) => (
                            <li key={w.key} data-testid="update-warning">
                              {w.msg}
                            </li>
                          ))}
                        </ul>
                      </Notice>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </section>
          ) : null}

          {offerRollback ? (
            <section className="rounded-lg border border-seam bg-panel p-4" aria-labelledby="update-rollback">
              <h2 id="update-rollback" className="text-[15px] font-semibold">
                {t('update.rollbackTitle')}
              </h2>
              <p className="mt-1 text-sm text-ink-slate">{t('update.rollbackHelp')}</p>
              <div className="mt-3">
                <Button
                  type="button"
                  variant="secondary"
                  disabled={running || rollbackMut.isPending}
                  onClick={() => {
                    rollbackMut.reset()
                    setRollbackOpen(true)
                  }}
                >
                  <RotateCcwIcon className="size-3.5" aria-hidden />
                  {rollbackOfferLabel}
                </Button>
              </div>
            </section>
          ) : null}
        </>
      ) : null}

      <Dialog
        open={applyOpen}
        onClose={() => setApplyOpen(false)}
        title={t('update.applyDialogTitle', { version: verified?.release_version || '' })}
        description={t('update.applyDialogDescription')}
        confirmLabel={applyMut.isPending ? t('update.starting') : t('update.applyConfirm')}
        confirmText="update"
        confirmDisabled={applyMut.isPending}
        danger
        onConfirm={() => applyMut.mutate(currentId)}
      >
        <ul className="list-disc ps-5 text-sm text-ink-slate">
          <li>{isSingleNode(status.layout) ? t('update.downtimeLite') : t('update.haPeerIfHealthy')}</li>
          <li>{t('update.noPowerOff')}</li>
          <li>
            {t('update.backupFirst', { n: Math.round((Number(status.backup_max_age_seconds) || 1800) / 60) })}{' '}
            <Link className="underline" to="/backup">
              {t('update.openBackup')}
            </Link>
          </li>
          <li>{t('update.autoRollback')}</li>
          <li>{t('update.agentNotChanged')}</li>
        </ul>
        {applyMut.isError ? (
          <div className="mt-3">
            <Notice tone="warning" title={t('update.applyRefused')}>
              {formatApiError(applyMut.error)}
            </Notice>
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={rollbackOpen}
        onClose={() => setRollbackOpen(false)}
        title={
          previous ? t('update.rollbackDialogTitle', { version: previous }) : t('update.rollbackDialogTitleUnknown')
        }
        description={t('update.rollbackDialogDescription')}
        confirmLabel={rollbackMut.isPending ? t('update.starting') : t('update.rollbackConfirm')}
        confirmText="rollback"
        confirmDisabled={rollbackMut.isPending}
        danger
        onConfirm={() => rollbackMut.mutate()}
      >
        <ul className="list-disc ps-5 text-sm text-ink-slate">
          <li>{isSingleNode(status.layout) ? t('update.downtimeLite') : t('update.haPeerIfHealthy')}</li>
          <li>{t('update.noPowerOff')}</li>
        </ul>
        {rollbackMut.isError ? (
          <div className="mt-3">
            <Notice tone="warning" title={t('update.rollbackRefused')}>
              {formatApiError(rollbackMut.error)}
            </Notice>
          </div>
        ) : null}
      </Dialog>
    </StandardPage>
  )
}

/**
 * W9-4: the pre-check warnings of the check (`{key, msg}` text only); anything else is dropped.
 * @param {unknown} raw
 * @returns {{ key: string, msg: string }[]}
 */
export function updateWarnings(raw) {
  if (!Array.isArray(raw)) return []
  return raw.filter((w) => w && typeof w === 'object' && typeof w.key === 'string' && typeof w.msg === 'string' && w.msg)
}
