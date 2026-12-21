import { useQuery } from '@tanstack/react-query'
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { DownloadIcon, Loader2Icon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { blobErrorDetail } from './lib/agentBundle.js'

/**
 * W7-LINUX P1a: the console offers no Linux (or macOS) agent until the appliance's release flag
 * (`released` on GET /admin/endpoints/linux-agent, SWG_AGENT_LINUX_RELEASED) says the Linux agent
 * passed its proof. Until then it says so plainly. An older appliance that does not report the
 * flag, or a request that fails, counts as not released.
 * W7-LINUX L7 (row 24): once released, an admin downloads this appliance's Linux bundle (the
 * generic .deb, the pin file and the per-appliance .deb); when it cannot be built the button is
 * disabled and the appliance's reason is shown.
 */
export default function LinuxAgentNote() {
  const { t } = useTranslation('computers')
  const infoQ = useQuery({
    queryKey: ['admin', 'linux-agent'],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints/linux-agent')
      return data
    },
    retry: false,
  })
  if (infoQ.data?.released !== true) {
    return <p className="text-sm text-ink-slate">{t('agent.linuxNotAvailable')}</p>
  }
  return <LinuxDownload info={infoQ.data} />
}

/** @param {{ info: Record<string, any> }} props */
function LinuxDownload({ info }) {
  const { t } = useTranslation('computers')
  const { isAdmin } = useAuth()
  const toast = useToast()
  const reasonId = useId()
  const [downloading, setDownloading] = useState(false)
  if (!isAdmin) return null
  const blocked = info?.available !== true
  const reason = blocked ? String(info?.message || t('agent.linuxUnavailable')) : ''

  async function onDownload() {
    setDownloading(true)
    try {
      const { data } = await api.get('/admin/endpoints/linux-agent/download', { responseType: 'blob' })
      const url = URL.createObjectURL(data)
      const a = document.createElement('a')
      a.href = url
      a.download = info?.download_filename || 'SWG-Agent-Linux.zip'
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
        variant="secondary"
        disabled={downloading || blocked}
        aria-describedby={reason ? reasonId : undefined}
        onClick={() => void onDownload()}
      >
        {downloading ? <Loader2Icon className="me-2 size-4 animate-spin" aria-hidden /> : <DownloadIcon className="me-2 size-4" aria-hidden />}
        {t('agent.linuxDownload')}
      </Button>
      {reason ? (
        <p id={reasonId} className="text-xs text-ink-slate" role="note">
          {reason}
        </p>
      ) : (
        <p className="text-xs text-ink-slate">{t('agent.linuxDownloadHelp')}</p>
      )}
    </div>
  )
}
