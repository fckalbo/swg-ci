import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { DownloadIcon, Loader2Icon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { useWindowsAgentInfo } from './hooks/useWindowsAgentInfo.js'
import { agentBundleBlockReason, blobErrorDetail } from './lib/agentBundle.js'

/**
 * Download the Windows agent bundle. Only admins may download (the route needs `admin`), so
 * other roles see nothing rather than a button that fails. When the appliance cannot build a
 * bundle (no bundle on Lite, F-085; appliance CA missing, F-082) the button is disabled and
 * says why and what to do.
 * @param {{ variant?: string }} props
 */
export default function DownloadAgentButton({ variant = 'secondary' }) {
  const { t } = useTranslation('computers')
  const { isAdmin } = useAuth()
  const toast = useToast()
  const reasonId = useId()
  const [downloading, setDownloading] = useState(false)
  const infoQ = useWindowsAgentInfo({ enabled: Boolean(isAdmin) })

  if (!isAdmin) return null

  const reason = agentBundleBlockReason(infoQ.data, { isError: infoQ.isError })
  const technical = String(infoQ.data?.message || (infoQ.isError ? formatApiError(infoQ.error) : '') || '').trim()

  async function onDownload() {
    setDownloading(true)
    try {
      const { data } = await api.get('/admin/endpoints/windows-agent/download', { responseType: 'blob' })
      const filename =
        infoQ.data?.download_filename ||
        (typeof data?.name === 'string' ? data.name : null) ||
        'SWG-Agent-Windows.zip'
      const url = URL.createObjectURL(data)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      toast(t('agent.downloadStarted'))
    } catch (err) {
      toast((await blobErrorDetail(err)) || formatApiError(err))
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="flex max-w-sm flex-col items-start gap-1">
      <Button
        type="button"
        variant={variant}
        disabled={downloading || infoQ.isLoading || Boolean(reason)}
        aria-describedby={reason ? reasonId : undefined}
        onClick={() => void onDownload()}
      >
        {downloading ? <Loader2Icon className="me-2 size-4 animate-spin" aria-hidden /> : <DownloadIcon className="me-2 size-4" aria-hidden />}
        {t('agent.download')}
      </Button>
      {reason ? (
        <div id={reasonId} className="text-xs text-ink-slate" role="note">
          <p>{t(`agent.reason.${reason}`)}</p>
          {reason === 'caMissing' ? (
            <Link to="/certificates" className="font-medium underline">
              {t('agent.openCertificates')}
            </Link>
          ) : null}
          {technical ? (
            <details className="mt-1">
              <summary className="cursor-pointer">{t('agent.technicalDetail')}</summary>
              <p className="mt-1 break-words font-mono">{technical}</p>
            </details>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}
