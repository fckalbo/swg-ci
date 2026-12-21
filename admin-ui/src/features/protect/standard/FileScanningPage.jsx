import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { UploadIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { RadioCard } from '@/components/ksar/RadioCard.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Toggle } from '@/components/ksar/Toggle.jsx'
import { UnsavedChangesGuard } from '@/components/ksar/UnsavedChangesGuard.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import {
  deriveFileScanUi,
  fileOverScanUploadLimit,
  mapTestScanVerdict,
  normaliseScanFailMode,
} from '@/features/protect/lib/fileScanState.js'
import { getScanStatus, postScanFile, putScanSettings } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

export default function FileScanningPage() {
  const { t } = useTranslation('protect')
  const { isSuperadmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const fileInputRef = useRef(/** @type {HTMLInputElement | null} */ (null))

  const statusQ = useQuery({
    queryKey: ['admin', 'scan', 'status'],
    queryFn: getScanStatus,
    refetchInterval: 30_000,
  })

  const s = statusQ.data || {}
  const ui = deriveFileScanUi(s)
  // BE-03 r3: the switch edits the stored admin switch (admin_switch_on); ff_file_scan_enabled is the
  // effective state (switch AND install flag) shown by the chip. Older sidecars send only the latter.
  const storedSwitch = Boolean(s.admin_switch_on ?? s.ff_file_scan_enabled)
  const storedMode = normaliseScanFailMode(s.scan_fail_mode)
  // BE-03 r4: until the admin edits, the form IS the stored setting (derived, not copied by an
  // effect), so no render shows defaults and Save is never live with values the admin did not pick.
  const [draft, setDraft] = useState(/** @type {{ enabled: boolean, mode: string } | null} */ (null))
  const enabled = draft ? draft.enabled : storedSwitch
  const failMode = draft ? draft.mode : storedMode
  const dirty = draft !== null && (enabled !== storedSwitch || failMode !== storedMode)
  const edit = (/** @type {{ enabled?: boolean, mode?: string }} */ change) =>
    setDraft({ enabled, mode: failMode, ...change })

  const saveMut = useMutation({
    mutationFn: () => putScanSettings({ enabled, mode: failMode }),
    onSuccess: async () => {
      toast(t('fileScan.saveOk'))
      // Drop the draft only once the refetched status holds the saved values (no flash back).
      await qc.invalidateQueries({ queryKey: ['admin', 'scan', 'status'] })
      setDraft(null)
    },
  })

  const [file, setFile] = useState(/** @type {File | null} */ (null))
  const scanMut = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error('no_file')
      const buf = await file.arrayBuffer()
      return postScanFile(buf, { filename: file.name })
    },
  })

  const chipTone = ui.chip === 'ready' ? 'allow' : ui.chip === 'down' ? 'block' : 'neutral'
  const chipLabel =
    ui.chip === 'ready'
      ? t('fileScan.scannerReady')
      : ui.chip === 'down'
        ? t('fileScan.scannerDown')
        : t('fileScan.scanningOff')

  const testVerdict = scanMut.data ? mapTestScanVerdict(scanMut.data) : null
  const overLimit = fileOverScanUploadLimit(file)

  return (
  <StandardPage
    title={t('fileScan.title')}
    subtitle={t('fileScan.subtitle')}
    honesty={t('fileScan.honesty')}
  >
    <UnsavedChangesGuard when={dirty && isSuperadmin} title={t('fileScan.unsavedTitle')} description={t('fileScan.unsavedBody')} />

    {statusQ.isPending ? <State kind="skeleton" title={t('fileScan.statusLoading')} /> : null}

    {statusQ.isError ? (
      <State
        kind="error"
        title={t('fileScan.statusError')}
        actionLabel={t('rules.retry')}
        onAction={() => void statusQ.refetch()}
      >
        {`${formatApiError(statusQ.error)} ${t('fileScan.statusErrorKeepsWorking')}`}
      </State>
    ) : null}

    {statusQ.isSuccess && ui.chip === 'down' ? (
      <Notice
        tone="warning"
        title={t('fileScan.degradedTitle')}
        action={
          <Link
            to="/health"
            className="inline-flex min-h-9 items-center rounded-md border border-seam-strong bg-panel px-3 text-sm font-medium text-ink hover:bg-panel-sunk"
          >
            {t('fileScan.openHealth')}
          </Link>
        }
      >
        <span data-testid="file-scan-scanner-down">{t('fileScan.degradedBody')}</span>
      </Notice>
    ) : null}

    {statusQ.isSuccess && ui.installOff ? (
      <Notice tone="warning" title={t('fileScan.installOffTitle')}>
        <span data-testid="file-scan-install-off">{t('fileScan.installOffBody')}</span>
      </Notice>
    ) : null}

    {statusQ.isSuccess && ui.httpsCoverage === 'plainHttpOnly' ? (
      <Notice tone="info" title={t('fileScan.plainHttpOnlyTitle')}>
        <span data-testid="file-scan-plain-http-only">{t('fileScan.plainHttpOnlyBody')}</span>
      </Notice>
    ) : null}

    {statusQ.isSuccess && ui.httpsCoverage === 'unknown' ? (
      <Notice tone="info">
        <span data-testid="file-scan-https-unknown">{t('fileScan.httpsUnknownBody')}</span>
      </Notice>
    ) : null}

    {statusQ.isSuccess ? (
      <div className="grid gap-4 lg:grid-cols-2">
        <section
          className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4"
          aria-labelledby="file-scan-settings"
          data-testid="file-scan-settings"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 id="file-scan-settings" className="text-base font-semibold text-ink">
                {t('fileScan.settingsTitle')}
              </h2>
              <p className="text-sm text-ink-slate">
                {isSuperadmin ? t('fileScan.settingsSubtitleAdmin') : t('fileScan.settingsSubtitleView')}
              </p>
            </div>
            <Chip tone={chipTone}>{chipLabel}</Chip>
          </div>

          <Toggle
            checked={enabled}
            disabled={!isSuperadmin || ui.installOff}
            onChange={(v) => edit({ enabled: v })}
            label={t('fileScan.toggleLabel')}
            id="file-scan-enabled"
          />

          <fieldset className="flex flex-col gap-2" disabled={!isSuperadmin || !enabled || ui.installOff}>
            <legend className="mb-1 text-sm font-medium text-ink">{t('fileScan.failModeLegend')}</legend>
            {ui.installOff ? (
              <p className="text-sm text-ink-slate" data-testid="file-scan-mode-locked">
                {t('fileScan.modeLockedInstallOff')}
              </p>
            ) : null}
            <RadioCard
              name="scan-fail-mode"
              label={t('fileScan.failModeLegend')}
              value={failMode}
              onChange={(v) => edit({ mode: v })}
              options={[
                {
                  value: 'detect_only',
                  title: t('fileScan.modeDetectTitle'),
                  description: t('fileScan.modeDetectBody'),
                },
                {
                  value: 'block',
                  title: t('fileScan.modeBlockTitle'),
                  description: t('fileScan.modeBlockBody'),
                },
              ]}
            />
          </fieldset>

          <dl className="flex justify-between gap-3 border-t border-seam pt-3 text-sm">
            <dt className="text-ink-slate">{t('fileScan.maxSize')}</dt>
            <dd className="font-medium text-ink">
              {s.max_scan_size_mb != null ? t('fileScan.maxSizeValue', { mb: s.max_scan_size_mb }) : '—'}
            </dd>
          </dl>

          {isSuperadmin ? (
            <Button variant="primary" disabled={!dirty || saveMut.isPending} onClick={() => saveMut.mutate()}>
              {saveMut.isPending ? t('fileScan.saving') : t('fileScan.save')}
            </Button>
          ) : null}
          {saveMut.isError ? (
            <Notice tone="warning" title={t('fileScan.saveFailed')}>
              {formatApiError(saveMut.error)}
            </Notice>
          ) : null}
        </section>

        <section
          className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4"
          aria-labelledby="file-scan-test"
        >
          <div>
            <h2 id="file-scan-test" className="text-base font-semibold text-ink">
              {t('fileScan.testTitle')}
            </h2>
            <p className="text-sm text-ink-slate">{t('fileScan.testSubtitle')}</p>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            className="sr-only"
            aria-label={t('fileScan.testTitle')}
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null)
              scanMut.reset()
            }}
          />
          <button
            type="button"
            className="flex min-h-[9rem] flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-seam-strong bg-panel-sunk px-4 py-6 text-sm text-ink-slate hover:bg-panel"
            onClick={() => fileInputRef.current?.click()}
          >
            <UploadIcon className="size-6 text-ink-slate" aria-hidden />
            <span>{t('fileScan.dropHint')}</span>
            {file ? <MonoText className="text-ink">{file.name}</MonoText> : null}
          </button>

          {overLimit ? (
            <Notice tone="warning" title={t('fileScan.uploadTooLargeTitle')}>
              {t('fileScan.uploadTooLargeBody')}
            </Notice>
          ) : null}

          <Button
            variant="secondary"
            disabled={!file || scanMut.isPending || overLimit || ui.chip === 'down'}
            onClick={() => scanMut.mutate()}
          >
            {scanMut.isPending ? t('fileScan.scanning') : t('fileScan.scanNow')}
          </Button>
          {ui.chip === 'down' ? (
            <p className="text-xs text-ink-slate" role="note">
              {t('fileScan.testDisabledReason')}
            </p>
          ) : null}

          {scanMut.isError ? (
            <State kind="error" title={t('fileScan.scanFailed')}>
              {formatApiError(scanMut.error)}
            </State>
          ) : null}

          {scanMut.isSuccess && scanMut.data ? (
            <div className="rounded-lg border border-seam bg-panel-sunk p-4">
              <div className="mb-2 flex flex-wrap items-center gap-2">
                {testVerdict === 'block' ? <Chip tone="block">{t('fileScan.verdictBlock')}</Chip> : null}
                {testVerdict === 'allow' ? <Chip tone="allow">{t('fileScan.verdictAllow')}</Chip> : null}
                {testVerdict === 'failOpen' ? <Chip tone="neutral">{t('fileScan.verdictFailOpen')}</Chip> : null}
                {testVerdict === 'unknown' ? <Chip tone="neutral">{t('fileScan.verdictUnknown')}</Chip> : null}
              </div>
              {file?.name ? <p className="text-sm font-medium text-ink">{file.name}</p> : null}
              {scanMut.data.signature ? (
                <p className="mt-1 text-sm text-ink-slate">
                  {t('fileScan.knownMalware', { sig: scanMut.data.signature })}
                </p>
              ) : null}
              <p className="mt-2 text-xs text-ink-slate">
                <MonoText>
                  SHA-256 {scanMut.data.sha256 || '—'}
                  {scanMut.data.fail_open ? ` · ${t('fileScan.failOpenNote')}` : ''}
                </MonoText>
              </p>
            </div>
          ) : null}
        </section>
      </div>
    ) : null}
  </StandardPage>
  )
}
