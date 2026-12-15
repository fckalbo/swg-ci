import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import TimedExceptionsPanel from './TimedExceptionsPanel.jsx'

export default function TimedExceptionsPage() {
  const { t } = useTranslation()
  return (
    <StandardPage
      title={t('settingsTimedExceptions.title', { defaultValue: 'Timed exceptions' })}
      subtitle={t('settingsTimedExceptions.subtitle', {
        defaultValue: 'Temporary site allows for everyone on this gateway (default 24 hours, max 30 days).',
      })}
    >
      <TimedExceptionsPanel />
    </StandardPage>
  )
}
