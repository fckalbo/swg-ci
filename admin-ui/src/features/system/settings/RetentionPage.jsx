import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import RetentionPanel from './RetentionPanel.jsx'

export default function RetentionPage() {
  const { t } = useTranslation()
  return (
    <StandardPage
      title={t('settingsRetention.title', { defaultValue: 'Retention' })}
      subtitle={t('settingsRetention.subtitle', {
        defaultValue: 'How long activity, logs and evidence are kept on this appliance.',
      })}
    >
      <RetentionPanel />
    </StandardPage>
  )
}
