import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { NotAllowed } from '@/components/ksar/NotAllowed.jsx'
import EmailPanel from './EmailPanel.jsx'

/** Y15–Y16 Email */
export default function EmailPage() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  if (!isAdmin) {
    return (
      <StandardPage title={t('settingsEmail.title')} subtitle={t('settingsEmail.subtitle')}>
        <NotAllowed detail={t('settingsEmail.notAllowed')} />
      </StandardPage>
    )
  }
  return (
    <StandardPage title={t('settingsEmail.title')} subtitle={t('settingsEmail.subtitle')} honesty={t('settingsEmail.honesty')}>
      <EmailPanel />
    </StandardPage>
  )
}
