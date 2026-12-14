import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import AppearancePanel from './AppearancePanel.jsx'

/** Y11 Appearance & language */
export default function AppearancePage() {
  const { t } = useTranslation()
  return (
    <StandardPage title={t('settingsAppearance.title')} subtitle={t('settingsAppearance.subtitle')}>
      <AppearancePanel embedded />
    </StandardPage>
  )
}
