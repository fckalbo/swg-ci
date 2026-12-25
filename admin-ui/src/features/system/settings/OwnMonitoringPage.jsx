import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import OwnMonitoringPanel from './OwnMonitoringPanel.jsx'

/** W9-6 (design §8): Settings > Use my monitoring. The panel says who may see and change it. */
export default function OwnMonitoringPage() {
  const { t } = useTranslation()
  return (
    <StandardPage title={t('ownMonitoring.title')} subtitle={t('ownMonitoring.subtitle')}>
      <OwnMonitoringPanel />
    </StandardPage>
  )
}
