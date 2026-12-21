import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { ActivityIcon, LaptopIcon, LockIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Drawer } from '@/components/ksar/Drawer.jsx'
import { GatePassage } from '@/components/ksar/GatePassage.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import DownloadAgentButton from './DownloadAgentButton.jsx'
import { formatRelativeHeartbeat } from './lib/formatRelative.js'
import {
  isAgentRefusing,
  isCaReenrolNeeded,
  isControlPlaneUnreachable,
  isNoGateway,
  isOffPath,
  isOldCertificate,
  needsAgentUpdate,
  pathStatus,
  refusedOrders,
} from './lib/fleetHealth.js'
import { pcGateSteps } from './lib/gateSteps.js'
import { channelErrorCodes, refusalText, unsupportedOsCodes } from './lib/unsupportedOs.js'

/**
 * W7-LINUX L7: each refused code in plain words, with the code itself for support.
 * @param {{ codes: string[], t: (key: string, opts?: Record<string, unknown>) => string }} props
 */
function RefusalList({ codes, t }) {
  return (
    <ul className="mt-2 space-y-1.5">
      {codes.map((code) => (
        <li key={code} className="text-sm">
          <span>{refusalText(code, t)}</span>{' '}
          <MonoText>{code}</MonoText>
        </li>
      ))}
    </ul>
  )
}

function pathChipTone(status) {
  if (status === 'offPath') return 'block'
  if (status === 'onPath') return 'allow'
  return 'safe'
}

/** @param {{ row: Record<string, unknown> | null, open: boolean, onClose: () => void, locale: string }} props */
export default function ComputerDetailDrawer({ row, open, onClose, locale }) {
  const { t } = useTranslation('computers')
  const auth = useAuth()
  const showActivity = canPerform(auth, 'investigate.activityLink')
  const toast = useToast()
  const qc = useQueryClient()
  const [disconnectOpen, setDisconnectOpen] = useState(false)

  const revokeMut = useMutation({
    mutationFn: async (deviceId) => {
      const { data } = await api.post(`/admin/endpoints/${deviceId}/revoke`)
      return data
    },
    onSuccess: () => {
      toast(t('detail.revoked'))
      qc.invalidateQueries({ queryKey: ['admin-endpoints'] })
      setDisconnectOpen(false)
      onClose()
    },
    onError: (err) => toast(formatApiError(err)),
  })

  if (!row) return null

  const status = pathStatus(row)
  const offPath = isOffPath(row)
  const noControl = isControlPlaneUnreachable(row)
  const noGateway = offPath && isNoGateway(row)
  const refusing = !noControl && isAgentRefusing(row)
  const refused = refusedOrders(row)
  const steps = pcGateSteps(row, t)
  const unsupported = unsupportedOsCodes(row)
  const channelErrors = channelErrorCodes(row)
  const host = row.hostname || row.device_id
  const relative = formatRelativeHeartbeat(row.last_heartbeat, locale)

  const footer = (
    <>
      <Button type="button" variant="ghost" onClick={onClose}>
        {t('detail.close')}
      </Button>
      <Button type="button" variant="primary" disabled title={t('detail.lockProxyGap')}>
        <LockIcon className="me-1.5 size-4" aria-hidden />
        {t('detail.lockProxy')}
      </Button>
    </>
  )

  return (
    <>
      <Drawer open={open} title={String(host)} onClose={onClose} footer={footer}>
        <div className="flex flex-col gap-4">
          <div>
            <Chip tone={pathChipTone(status)}>{t(`path.${status}`)}</Chip>
            <p className="mt-2 text-sm text-ink-slate">
              {row.user || '—'}
              {relative ? ` · ${t('detail.checkedIn', { when: relative })}` : null}
            </p>
          </div>

          {offPath ? (
            <Notice tone="warning" title={noGateway ? t('detail.noGatewayTitle') : t('detail.offPathTitle')}>
              {noGateway ? t('detail.noGatewayBody') : t('detail.offPathBody')}
            </Notice>
          ) : null}

          {noControl ? (
            <Notice tone="warning" title={t('detail.noControlTitle')}>
              <p>{t('detail.noControlBody')}</p>
              <ul className="mt-2 list-disc space-y-1 ps-5">
                <li>{t('detail.noControlCauseBundle')}</li>
                <li>{t('detail.noControlCausePort')}</li>
              </ul>
            </Notice>
          ) : null}

          {refusing ? (
            <Notice tone="warning" title={t('detail.agentRefusingTitle')}>
              <p>{needsAgentUpdate(row) ? t('detail.needsUpdateBody') : t('detail.refusingBody')}</p>
              <p className="mt-2 text-xs text-ink-slate">{t('detail.refusedLabel')}</p>
              {refused.length ? (
                <ul className="mt-1 space-y-0.5" data-testid="pc-refused-orders">
                  {refused.map((code) => (
                    <li key={code}>
                      <MonoText>{code}</MonoText>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-xs">{t('detail.refusedNone')}</p>
              )}
            </Notice>
          ) : null}

          {unsupported.length ? (
            <Notice tone="info" title={t('detail.unsupportedOsTitle')}>
              <p>{t('detail.unsupportedOsBody')}</p>
              <RefusalList codes={unsupported} t={t} />
            </Notice>
          ) : null}

          {channelErrors.length ? (
            <Notice tone="warning" title={t('detail.channelErrorTitle')}>
              <p>{t('detail.channelErrorBody')}</p>
              <RefusalList codes={channelErrors} t={t} />
            </Notice>
          ) : null}

          <section aria-labelledby="pc-gate-heading">
            <h3 id="pc-gate-heading" className="text-sm font-semibold text-ink">
              {t('detail.gateHeading')}
            </h3>
            <GatePassage label={t('detail.gateHeading')} steps={steps} />
          </section>

          {offPath ? (
            <Notice tone="info" title={t('detail.nextTitle')}>
              {noGateway ? t('detail.noGatewayNextBody') : t('detail.nextBody')}
            </Notice>
          ) : null}

          {noControl ? (
            <Notice tone="info" title={t('detail.noControlNextTitle')}>
              <p>{t('detail.noControlNextBody')}</p>
              <p className="mt-1 text-xs text-ink-slate">{t('detail.noControlNextHelp')}</p>
              <div className="mt-3">
                <DownloadAgentButton />
              </div>
            </Notice>
          ) : null}

          <dl className="grid gap-2 text-sm">
            <DetailRow
              label={t('detail.reportedUser')}
              value={
                <>
                  {String(row.user || row.upn || '—')}
                  <span className="block text-xs font-normal text-ink-slate">{t('detail.reportedUserHint')}</span>
                </>
              }
            />
            <DetailRow
              label={t('detail.directoryName')}
              value={<MonoText>{row.ad_computer_name || '—'}</MonoText>}
            />
            <DetailRow label={t('detail.os')} value={String(row.os || '—')} />
            <DetailRow
              label={t('detail.address')}
              value={<MonoText>{row.client_ip || row.last_ip || row.ip || '—'}</MonoText>}
            />
            <DetailRow
              label={t('detail.agent')}
              value={
                <MonoText>
                  {row.agent_version || row.telemetry?.agent_version || '—'}
                </MonoText>
              }
            />
            <DetailRow
              label={t('detail.licence')}
              value={row.license_valid ? t('detail.licenceSeat') : t('detail.licenceNone')}
            />
            <DetailRow
              label={t('detail.certificate')}
              value={
                isCaReenrolNeeded(row)
                  ? t('detail.certReenrolLabel')
                  : isOldCertificate(row)
                    ? t('detail.certOldLabel')
                    : t('detail.certCurrentLabel')
              }
            />
          </dl>

          <Notice tone="viewOnly" title={t('detail.lockProxyUnavailableTitle')}>
            {t('detail.lockProxyUnavailableBody')}
          </Notice>

          <div className="flex flex-wrap gap-2 border-t border-seam pt-4">
            {showActivity ? (
              <Link
                to={`/activity?q=${encodeURIComponent(String(row.hostname || row.device_id || ''))}`}
                className="inline-flex min-h-9 items-center rounded-md px-3.5 text-sm font-medium text-ink-slate hover:bg-petrol-wash hover:text-ink"
              >
                <ActivityIcon className="me-1.5 size-4" aria-hidden />
                {t('detail.activity')}
              </Link>
            ) : null}
            <Link
              to={`/computers/${encodeURIComponent(String(row.device_id))}/software`}
              className="inline-flex min-h-9 items-center rounded-md px-3.5 text-sm font-medium text-ink-slate hover:bg-petrol-wash hover:text-ink"
            >
              <LaptopIcon className="me-1.5 size-4" aria-hidden />
              {t('detail.software')}
            </Link>
            <Button type="button" variant="danger-outline" onClick={() => setDisconnectOpen(true)}>
              {t('detail.disconnect')}
            </Button>
          </div>
        </div>
      </Drawer>

      <Dialog
        open={disconnectOpen}
        title={t('disconnect.title')}
        description={t('disconnect.body')}
        confirmText={String(host)}
        confirmLabel={t('disconnect.confirm')}
        danger
        onClose={() => setDisconnectOpen(false)}
        onConfirm={() => revokeMut.mutate(row.device_id)}
        confirmDisabled={revokeMut.isPending}
      >
        <ul className="mt-2 list-disc space-y-1 ps-5 text-sm text-ink-slate">
          <li>{t('disconnect.changesPolicy')}</li>
          <li>{t('disconnect.changesSeat')}</li>
          <li>{t('disconnect.changesTraffic')}</li>
        </ul>
        <p className="mt-3 text-sm text-ink-slate">{t('disconnect.unchanged')}</p>
      </Dialog>
    </>
  )
}

/** @param {{ label: string, value: import('react').ReactNode }} props */
export function DetailRow({ label, value }) {
  return (
    <div className="flex flex-wrap justify-between gap-2 border-b border-seam pb-2">
      <dt className="text-ink-slate">{label}</dt>
      <dd className="font-medium text-ink">{value}</dd>
    </div>
  )
}
