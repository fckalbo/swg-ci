import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import ClientGatewayProfile from '@/features/network/components/ClientGatewayProfile.jsx'

/** Client gateway profile without PAC export (project lock: no PAC). */
export default function ClientGatewayPanel() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  if (!isSuperadmin) {
    return <Notice tone="viewOnly">{t('network.clientSuperadmin')}</Notice>
  }
  return <ClientGatewayProfile hidePacExport />
}
