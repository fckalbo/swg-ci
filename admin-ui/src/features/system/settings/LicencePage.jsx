import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { NotAllowed } from '@/components/ksar/NotAllowed.jsx'
import LicencePanel from './LicencePanel.jsx'

/** Y18 Licence & billing */
export default function LicencePage() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  if (!isAdmin) {
    return (
      <StandardPage title={t('billing.title')} subtitle={t('billing.subtitle')}>
        <NotAllowed detail={t('settingsHub.adminOnlyNote')} />
      </StandardPage>
    )
  }
  return (
    <StandardPage title={t('billing.title')} subtitle={t('billing.subtitle')}>
      <LicencePanel embedded />
    </StandardPage>
  )
}
