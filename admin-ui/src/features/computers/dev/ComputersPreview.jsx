import { useTranslation } from 'react-i18next'
import ComputersFleetPage from '@/features/computers/ComputersFleetPage.jsx'

/** Dev-only layout harness for screenshots (route is DEV-guarded in App.jsx). */
export default function ComputersPreview() {
  const { t } = useTranslation('computers')
  return (
    <div className="flex flex-col gap-6 p-4" data-testid="computers-preview">
      <p className="text-sm text-ink-slate">{t('dev.previewNote')}</p>
      <ComputersFleetPage />
    </div>
  )
}
